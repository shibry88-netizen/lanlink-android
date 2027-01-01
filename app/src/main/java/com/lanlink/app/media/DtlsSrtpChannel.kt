package com.lanlink.app.media

import com.lanlink.app.crypto.Primitives
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.experimental.and

/**
 * 与 Rust `crates/media` 字节级一致的 DTLS-profile 记录层 + RFC 3711 SRTP + RTP/H.264 通道。
 * 加密原语由 JCA 提供（AES/CTR、HmacSHA256、HmacSHA1），密钥派生与包头布局逐字段对齐。
 */
class DtlsSrtpChannel(
    shared: ByteArray,
    salt: ByteArray,
    isClient: Boolean,
    localMediaPort: Int = 47831,
    private val mtu: Int = 1200,
    val channelId: Int = 1,
) {
    companion object {
        const val RECORD_ALERT = 21.toByte()
        const val RECORD_HANDSHAKE = 22.toByte()
        const val RECORD_APPLICATION = 23.toByte()
        const val DTLS_MAJOR = 0xFE.toByte()
        const val DTLS_MINOR = 0xFD.toByte()
        const val HEADER_LEN = 13
        const val MAC_LEN = 16
        const val SRTP_TAG_LEN = 10
        const val RTP_PT_H264 = 96
        const val RTP_PT_OPUS = 111
        const val VIDEO_SSRC = 0x4C414E4C
        const val AUDIO_SSRC = 0x4C415544
        const val NALU_FU_A = 28
        const val NALU_STAP_A = 24
        private val X25519_BASE = byteArrayOf(9) + ByteArray(31)

        fun deriveDtlsKeys(shared: ByteArray, salt: ByteArray, isClient: Boolean): DtlsKeys {
            val okm = Primitives.hkdfSha256(shared, salt, "lanlink-dtls-v1".toByteArray(), 144)
            val aEnc = okm.copyOfRange(0, 16)
            val bEnc = okm.copyOfRange(16, 32)
            val aMac = okm.copyOfRange(32, 64)
            val bMac = okm.copyOfRange(64, 96)
            val aIv = okm.copyOfRange(96, 112)
            val bIv = okm.copyOfRange(112, 128)
            return if (isClient) {
                DtlsKeys(aEnc, bEnc, aMac, bMac, aIv, bIv)
            } else {
                DtlsKeys(bEnc, aEnc, bMac, aMac, bIv, aIv)
            }
        }

        fun deriveSrtpKeys(shared: ByteArray, salt: ByteArray, isClient: Boolean): SrtpKeys {
            val okm = Primitives.hkdfSha256(shared, salt, "lanlink-srtp-v1".toByteArray(), 60)
            val aMk = okm.copyOfRange(0, 16)
            val aMs = okm.copyOfRange(16, 30)
            val bMk = okm.copyOfRange(30, 46)
            val bMs = okm.copyOfRange(46, 60)
            val a = deriveDirection(aMk, aMs)
            val b = deriveDirection(bMk, bMs)
            return if (isClient) {
                SrtpKeys(a.first, a.second, a.third, b.first, b.second, b.third)
            } else {
                SrtpKeys(b.first, b.second, b.third, a.first, a.second, a.third)
            }
        }

        private fun deriveDirection(mk: ByteArray, ms: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
            return Triple(rfc3711Kdf(mk, ms, 0x00, 16), rfc3711Kdf(mk, ms, 0x01, 20),
                rfc3711Kdf(mk, ms, 0x02, 14))
        }

        /** RFC 3711 §4.3.2 KDF。 */
        fun rfc3711Kdf(masterKey: ByteArray, masterSalt: ByteArray, label: Int, len: Int): ByteArray {
            val out = ByteArray(len)
            var offset = 0
            var n = 0
            while (offset < len) {
                val iv = ByteArray(16)
                System.arraycopy(masterSalt, 0, iv, 0, 14)
                iv[14] = (label xor (n ushr 8)).toByte()
                iv[15] = (n and 0xFF).toByte()
                val block = Primitives.aes128Ctr(ByteArray(16), iv, masterKey)
                val take = minOf(16, len - offset)
                System.arraycopy(block, 0, out, offset, take)
                offset += take
                n++
            }
            return out
        }

        fun srtpIv(salt: ByteArray, ssrc: Int, packetIndex: Long): ByteArray {
            val iv = ByteArray(16)
            System.arraycopy(salt, 0, iv, 0, 14)
            for (i in 0..3) iv[i] = (iv[i].toInt() xor ((ssrc ushr (24 - 8 * i)) and 0xFF)).toByte()
            for (i in 0..5) {
                val shift = 40 - 8 * i
                iv[4 + i] = (iv[4 + i].toInt() xor ((packetIndex ushr shift) and 0xFFL).toInt()).toByte()
            }
            return iv
        }

        fun dtlsCounterBlock(iv: ByteArray, epoch: Int, seq: Long): ByteArray {
            val c = ByteArray(16)
            System.arraycopy(iv, 0, c, 0, 4)
            c[4] = (epoch ushr 8).toByte()
            c[5] = epoch.toByte()
            for (i in 0..5) c[6 + i] = (seq ushr (40 - 8 * i)).toByte()
            c[12] = 0; c[13] = 0; c[14] = 0; c[15] = 2
            return c
        }

        fun dtlsSeal(kind: Byte, epoch: Int, seq: Long, plaintext: ByteArray, keys: DtlsKeys): ByteArray {
            require(seq < (1L shl 48))
            val bodyLen = plaintext.size + MAC_LEN
            require(bodyLen <= 0xFFFF)
            val header = ByteArray(HEADER_LEN)
            header[0] = kind
            header[1] = DTLS_MAJOR
            header[2] = DTLS_MINOR
            header[3] = (epoch ushr 8).toByte()
            header[4] = epoch.toByte()
            for (i in 0..5) header[5 + i] = (seq ushr (40 - 8 * i)).toByte()
            header[11] = (bodyLen ushr 8).toByte()
            header[12] = bodyLen.toByte()
            val ct = Primitives.aes128Ctr(plaintext, dtlsCounterBlock(keys.txIv, epoch, seq), keys.txEnc)
            val tag = Primitives.hmacSha256(keys.txMac, header + ct).copyOfRange(0, MAC_LEN)
            return header + ct + tag
        }

        fun dtlsOpen(packet: ByteArray, expectedEpoch: Int, keys: DtlsKeys,
                     replay: ReplayWindow): ByteArray? {
            if (packet.size < HEADER_LEN + MAC_LEN) return null
            if (packet[1] != DTLS_MAJOR || packet[2] != DTLS_MINOR) return null
            val epoch = ((packet[3].toInt() and 0xFF) shl 8) or (packet[4].toInt() and 0xFF)
            if (epoch != expectedEpoch) return null
            var seq = 0L
            for (i in 0..5) seq = (seq shl 8) or (packet[5 + i].toLong() and 0xFFL)
            val bodyLen = ((packet[11].toInt() and 0xFF) shl 8) or (packet[12].toInt() and 0xFF)
            if (bodyLen < MAC_LEN || HEADER_LEN + bodyLen != packet.size) return null
            val ct = packet.copyOfRange(HEADER_LEN, packet.size - MAC_LEN)
            val tag = packet.copyOfRange(packet.size - MAC_LEN, packet.size)
            val header = packet.copyOfRange(0, HEADER_LEN)
            val expected = Primitives.hmacSha256(keys.rxMac, header + ct).copyOfRange(0, MAC_LEN)
            if (!Primitives.constantTimeEq(tag, expected)) return null
            if (!replay.checkAndUpdate(seq)) return null
            return Primitives.aes128Ctr(ct, dtlsCounterBlock(keys.rxIv, epoch, seq), keys.rxEnc)
        }

        fun splitAnnexB(data: ByteArray): List<ByteArray> {
            val out = mutableListOf<ByteArray>()
            var start = 0
            var i = 0
            while (i + 2 < data.size) {
                if (data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 1.toByte()) {
                    if (i > start && data.copyOfRange(start, i).any { it != 0.toByte() }) {
                        out.add(data.copyOfRange(start, i))
                    }
                    start = i + 3
                    i += 3
                    continue
                }
                i++
            }
            if (start < data.size && data.copyOfRange(start, data.size).any { it != 0.toByte() }) {
                out.add(data.copyOfRange(start, data.size))
            }
            return out
        }

        /** 标准向量自检：AES-128-CTR（CTR 首块密钥流等价于 AES_ECB(计数器块)，零明文异或后即 FIPS-197 密文）、SHA-1、HMAC-SHA256/1。 */
        fun selfTest(): Boolean {
            // CTR 模式下 C = P xor AES_ECB(计数器块)。取零明文、计数器块为 00112233...，
            // 输出应等于 FIPS-197 单块向量 69c4e0d8...（此前误把该向量当作 ECB 明文并以零 IV 调用，必然自检失败）。
            val aes = Primitives.aes128Ctr(
                ByteArray(16),
                Primitives.parseHex("00112233445566778899aabbccddeeff"),
                Primitives.parseHex("000102030405060708090a0b0c0d0e0f"),
            )
            if (Primitives.toHex(aes) != "69c4e0d86a7b0430d8cdb78070b4c55a") return false
            if (Primitives.toHex(Primitives.sha1("abc".toByteArray()))
                != "a9993e364706816aba3e25717850c26c9cd0d89d") return false
            val key = ByteArray(20) { 0x0B }
            if (Primitives.toHex(Primitives.hmacSha1(key, "Hi There".toByteArray()))
                != "b617318655057264e28bc0b6fb378c8ef146be00") return false
            if (Primitives.toHex(Primitives.hmacSha256(key, "Hi There".toByteArray()))
                != "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") return false
            return true
        }
    }

    data class DtlsKeys(
        val txEnc: ByteArray, val rxEnc: ByteArray,
        val txMac: ByteArray, val rxMac: ByteArray,
        val txIv: ByteArray, val rxIv: ByteArray,
    )

    data class SrtpKeys(
        val txEnc: ByteArray, val txAuth: ByteArray, val txSalt: ByteArray,
        val rxEnc: ByteArray, val rxAuth: ByteArray, val rxSalt: ByteArray,
    )

    data class RtpHeader(
        val seq: Int, val timestamp: Long, val ssrc: Int, val marker: Boolean,
        val payloadType: Int, val headerLen: Int,
    )

    class ReplayWindow {
        private var maxSeq = -1L
        private var bitmap = 0L
        fun checkAndUpdate(seq: Long): Boolean {
            if (seq > maxSeq) {
                val shift = (seq - maxSeq).coerceAtMost(64).toInt()
                bitmap = (bitmap shl shift) or 1L
                maxSeq = seq
                return true
            }
            val diff = (maxSeq - seq).coerceAtMost(64).toInt()
            if (diff >= 64 || (bitmap ushr diff) and 1L != 0L) return false
            bitmap = bitmap or (1L shl diff)
            return true
        }
    }

    inner class SrtpContext(private val keys: SrtpKeys) {
        private var txRoc = 0L
        private var txSeq: Int? = null
        private var rxRoc = 0L
        private var rxMaxIndex = 0L
        private val rxReplay = ReplayWindow()

        fun protect(rtp: ByteArray): ByteArray {
            val (hdr, off) = parseRtp(rtp)
            val prev = txSeq
            if (prev != null && hdr.seq < prev) txRoc = (txRoc + 1) and 0xFFFFFFFFL
            txSeq = hdr.seq
            val index = (txRoc shl 16) or hdr.seq.toLong()
            val iv = srtpIv(keys.txSalt, hdr.ssrc, index)
            val header = rtp.copyOfRange(0, off)
            val ct = Primitives.aes128Ctr(rtp.copyOfRange(off, rtp.size), iv, keys.txEnc)
            val tag = Primitives.hmacSha1(keys.txAuth, header + ct + rocBytes(txRoc))
                .copyOfRange(0, SRTP_TAG_LEN)
            return header + ct + tag
        }

        fun unprotect(packet: ByteArray): ByteArray? {
            val (hdr, off) = parseRtp(packet)
            if (packet.size < off + SRTP_TAG_LEN) return null
            val ct = packet.copyOfRange(off, packet.size - SRTP_TAG_LEN)
            val tag = packet.copyOfRange(packet.size - SRTP_TAG_LEN, packet.size)
            var roc = rxRoc
            var index = (roc shl 16) or hdr.seq.toLong()
            if (index + 0x8000L < rxMaxIndex) {
                roc = (roc + 1) and 0xFFFFFFFFL
                index = (roc shl 16) or hdr.seq.toLong()
            } else if (index > rxMaxIndex + 0x8000L && roc > 0) {
                roc = (roc - 1) and 0xFFFFFFFFL
                index = (roc shl 16) or hdr.seq.toLong()
            }
            val expected = Primitives.hmacSha1(keys.rxAuth,
                packet.copyOfRange(0, off) + ct + rocBytes(roc)).copyOfRange(0, SRTP_TAG_LEN)
            if (!Primitives.constantTimeEq(tag, expected)) return null
            if (!rxReplay.checkAndUpdate(index)) return null
            rxRoc = roc
            rxMaxIndex = maxOf(rxMaxIndex, index)
            val payload = Primitives.aes128Ctr(ct, srtpIv(keys.rxSalt, hdr.ssrc, index), keys.rxEnc)
            return packet.copyOfRange(0, off) + payload
        }

        private fun rocBytes(roc: Long): ByteArray = byteArrayOf(
            (roc ushr 24).toByte(), (roc ushr 16).toByte(),
            (roc ushr 8).toByte(), roc.toByte(),
        )
    }

    class NaluReassembler {
        private val fuBuffer = ByteArrayOutputStreamCompat()
        private var fuActive = false
        private var expectedSeq = 0

        fun push(payload: ByteArray, seq: Int): ByteArray? {
            if (payload.size < 2) return null
            val type = payload[0].toInt() and 0x1F
            when (type) {
                in 1..23 -> { fuActive = false; return payload.copyOf() }
                NALU_STAP_A -> {
                    var pos = 1
                    while (pos + 2 <= payload.size) {
                        val n = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
                        pos += 2
                        if (pos + n > payload.size) break
                        if (n > 0) return payload.copyOfRange(pos, pos + n)
                        pos += n
                    }
                    return null
                }
                NALU_FU_A -> {
                    val fh = payload[1].toInt() and 0xFF
                    val start = fh and 0x80 != 0
                    val end = fh and 0x40 != 0
                    val typeId = fh and 0x1F
                    if (start) {
                        fuBuffer.reset()
                        fuBuffer.write(((payload[0].toInt() and 0xE0) or typeId))
                        fuActive = true
                    } else if (!fuActive || seq != expectedSeq) {
                        fuActive = false
                        return null
                    }
                    fuBuffer.write(payload, 2, payload.size - 2)
                    expectedSeq = (seq + 1) and 0xFFFF
                    if (end) {
                        fuActive = false
                        return fuBuffer.toByteArray()
                    }
                    return null
                }
                else -> return null
            }
        }
    }

    private class ByteArrayOutputStreamCompat {
        private var data = ByteArray(2048)
        private var len = 0
        fun reset() { len = 0 }
        fun write(v: Int) {
            ensure(1)
            data[len++] = v.toByte()
        }
        fun write(src: ByteArray, off: Int, count: Int) {
            ensure(count)
            System.arraycopy(src, off, data, len, count)
            len += count
        }
        fun toByteArray(): ByteArray = data.copyOf(len)
        private fun ensure(extra: Int) {
            if (len + extra <= data.size) return
            var cap = data.size * 2
            while (cap < len + extra) cap *= 2
            data = data.copyOf(cap)
        }
    }

    private val dtlsKeys = deriveDtlsKeys(shared, salt, isClient)
    private val srtpKeys = deriveSrtpKeys(shared, salt, isClient)
    // 视频与音频各自独立的 SRTP ROC/重放状态（RFC 3711 按 SSRC 维护）
    private val videoSrtp = SrtpContext(srtpKeys)
    private val audioSrtp = SrtpContext(srtpKeys)
    private val dtlsReplay = ReplayWindow()
    private val reassembler = NaluReassembler()
    private val videoRtx = RtxCache()
    private val audioRtx = RtxCache(RtxSpec.RTX_MAX_CACHE / 2)
    private val videoNack = NackTracker(1)
    private val audioNack = NackTracker(1)
    private val outVideoNack = java.util.Collections.synchronizedList(mutableListOf<Int>())
    // 去重键：(RTP 时间戳, SSRC, 该时间戳内的 NALU 序号)，同一帧的 SPS/PPS/IDR 共享时间戳
    private val seenFrames = mutableListOf<Triple<Long, Int, Int>>()
    private val socket = DatagramSocket(localMediaPort).apply { soTimeout = 200 }
    private var remote: InetAddress? = null
    private var remotePort = 0
    private var rtpSeq = 1
    private var audioRtpSeq = 1
    private var lastSps: ByteArray? = null
    private var lastPps: ByteArray? = null
    private var forceKeyframe = true
    private var txSeq = 0L
    @Volatile private var running = true

    fun connect(host: String, port: Int) {
        remote = InetAddress.getByName(host)
        remotePort = port
    }

    fun requestKeyframe() { forceKeyframe = true }

    fun sendFrame(annexB: ByteArray, timestamp: Long) {
        val nalus = splitAnnexB(annexB)
        if (nalus.isEmpty()) return
        for (n in nalus) {
            when (n[0].toInt() and 0x1F) {
                7 -> lastSps = n.copyOf()
                8 -> lastPps = n.copyOf()
            }
        }
        val isKeyframe = forceKeyframe || nalus.any { (it[0].toInt() and 0x1F) == 5 }
        val maxPayload = (mtu - 12 - 13 - 16 - 10).coerceAtLeast(64)
        if (isKeyframe) {
            forceKeyframe = false
            lastSps?.let { sendNalu(it, timestamp, maxPayload) }
            lastPps?.let { sendNalu(it, timestamp, maxPayload) }
        }
        for (n in nalus) {
            val type = n[0].toInt() and 0x1F
            if (type == 7 || type == 8) continue
            sendNalu(n, timestamp, maxPayload)
        }
    }

    fun sendAudioFrame(opus: ByteArray, timestamp: Long) {
        val seq = audioRtpSeq
        val rtp = buildRtp(seq, timestamp, AUDIO_SSRC, false, RTP_PT_OPUS, opus)
        audioRtpSeq = (seq + 1) and 0xFFFF
        audioRtx.store(seq, rtp, timestamp, System.currentTimeMillis())
        sendEncryptedRtp(rtp)
    }

    private fun sendNalu(nalu: ByteArray, timestamp: Long, maxPayload: Int) {
        val nalHeader = nalu[0].toInt() and 0xFF
        val nalType = nalHeader and 0x1F
        val packets = mutableListOf<ByteArray>()
        if (nalu.size <= maxPayload) {
            packets.add(buildRtp(rtpSeq, timestamp, VIDEO_SSRC, true, RTP_PT_H264, nalu))
            rtpSeq = (rtpSeq + 1) and 0xFFFF
        } else {
            val indicator = (nalHeader and 0xE0) or NALU_FU_A
            val body = nalu.copyOfRange(1, nalu.size)
            val step = (maxPayload - 2).coerceAtLeast(1)
            val chunks = mutableListOf<ByteArray>()
            var pos = 0
            while (pos < body.size) {
                val end = minOf(pos + step, body.size)
                chunks.add(body.copyOfRange(pos, end))
                pos = end
            }
            val count = chunks.size
            chunks.forEachIndexed { idx, chunk ->
                val s = if (idx == 0) 0x80 else 0
                val e = if (idx + 1 == count) 0x40 else 0
                val payload = byteArrayOf(indicator.toByte(), (s or e or nalType).toByte()) + chunk
                packets.add(buildRtp(rtpSeq, timestamp, VIDEO_SSRC, idx + 1 == count, RTP_PT_H264, payload))
                rtpSeq = (rtpSeq + 1) and 0xFFFF
            }
        }
        for (rtp in packets) {
            val seq = ((rtp[2].toInt() and 0xFF) shl 8) or (rtp[3].toInt() and 0xFF)
            videoRtx.store(seq, rtp, timestamp, System.currentTimeMillis())
            sendEncryptedRtp(rtp)
        }
    }

    private fun sendEncryptedRtp(rtp: ByteArray) {
        val dest = remote ?: return
        val ctx = if ((rtp[1].toInt() and 0x7F) == RTP_PT_OPUS) audioSrtp else videoSrtp
        val srtpPacket = ctx.protect(rtp)
        val record = dtlsSeal(RECORD_APPLICATION, 0, txSeq, srtpPacket, dtlsKeys)
        txSeq++
        socket.send(DatagramPacket(record, record.size, dest, remotePort))
    }

    /** 收到对端 MediaFeedback 后按 NACK 序列从 RTX 缓存重传原始 RTP 包。 */
    fun handleFeedback(fb: MediaFeedback): Int {
        val cache = if (fb.isAudio) audioRtx else videoRtx
        var count = 0
        for (seq in fb.nackSeqs) {
            val rtp = cache.retrieve(seq, System.currentTimeMillis()) ?: continue
            sendEncryptedRtp(rtp)
            count++
        }
        return count
    }

    /** 周期生成视频反馈（NACK + 残余丢包），供控制信道发送。 */
    fun pollVideoFeedback(rttMs: Int, jitterMs: Int, renderedFps: Int, decodeMs: Int): MediaFeedback {
        val (tickNack, _) = videoNack.onTick(System.currentTimeMillis())
        val merged = mutableSetOf<Int>()
        synchronized(outVideoNack) { merged.addAll(outVideoNack); outVideoNack.clear() }
        merged.addAll(tickNack)
        return MediaFeedback(
            isAudio = false, nackSeqs = merged.toList().take(RtxSpec.NACK_MAX_SEQS),
            rttMs = rttMs, jitterMs = jitterMs, lossRatio = videoNack.lossRatio(),
            renderedFps = renderedFps, decodeMs = decodeMs, channelId = channelId,
        )
    }

    fun pollAudioFeedback(): MediaFeedback {
        val (nack, _) = audioNack.onTick(System.currentTimeMillis())
        return MediaFeedback(isAudio = true, nackSeqs = nack,
            lossRatio = audioNack.lossRatio(), channelId = channelId)
    }

    fun startReceiving(
        onFrame: (ByteArray) -> Unit,
        onAudio: (ByteArray) -> Unit = {},
        onError: (String) -> Unit = {},
        onFeedback: (MediaFeedback) -> Unit = {},
    ) {
        Thread({
            val buf = ByteArray(65535)
            var lastFbMs = 0L
            var lastVideoTs = -1L
            var naluIdxInTs = 0
            while (running) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    socket.receive(pkt)
                    val now = System.currentTimeMillis()
                    val inner = dtlsOpen(pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length),
                        0, dtlsKeys, dtlsReplay) ?: continue
                    val ctx = if ((inner[1].toInt() and 0x7F) == RTP_PT_OPUS) audioSrtp else videoSrtp
                    val rtp = ctx.unprotect(inner) ?: continue
                    val (hdr, off) = parseRtp(rtp)
                    if (hdr.payloadType == RTP_PT_OPUS) {
                        audioNack.onPacket(hdr.seq, now)
                        onAudio(rtp.copyOfRange(off, rtp.size))
                        continue
                    }
                    val nacks = videoNack.onPacket(hdr.seq, now)
                    if (nacks.isNotEmpty()) synchronized(outVideoNack) { outVideoNack.addAll(nacks) }
                    val nalu = reassembler.push(rtp.copyOfRange(off, rtp.size), hdr.seq) ?: continue
                    val frame = byteArrayOf(0, 0, 0, 1) + nalu
                    val naluIdx = if (hdr.timestamp == lastVideoTs) {
                        naluIdxInTs += 1; naluIdxInTs
                    } else {
                        lastVideoTs = hdr.timestamp; naluIdxInTs = 0; 0
                    }
                    val shouldRender = synchronized(seenFrames) {
                        ChannelSwitcher.shouldRender(Triple(hdr.timestamp, VIDEO_SSRC, naluIdx), seenFrames)
                    }
                    if (!shouldRender) continue
                    onFrame(frame)
                    if (now - lastFbMs >= 100L) {
                        lastFbMs = now
                        onFeedback(pollVideoFeedback(0, 0, 0, 0))
                    }
                } catch (e: java.net.SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    if (running) onError("媒体接收错误: ${e.message}")
                }
            }
        }, "lanlink-media-rx").apply { isDaemon = true; start() }
    }

    fun close() {
        running = false
        socket.close()
    }

    private fun parseRtp(data: ByteArray): Pair<RtpHeader, Int> {
        require(data.size >= 12)
        val version = (data[0].toInt() ushr 6) and 0x03
        require(version == 2) { "不支持的 RTP 版本 $version" }
        val csrc = data[0].toInt() and 0x0F
        val marker = (data[1].toInt() and 0x80) != 0
        val pt = data[1].toInt() and 0x7F
        val seq = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        var ts = 0L
        for (i in 4..7) ts = (ts shl 8) or (data[i].toLong() and 0xFFL)
        var ssrc = 0
        for (i in 8..11) ssrc = (ssrc shl 8) or (data[i].toInt() and 0xFF)
        var off = 12 + csrc * 4
        if ((data[0].toInt() and 0x10) != 0) {
            require(off + 4 <= data.size)
            val words = ((data[off + 2].toInt() and 0xFF) shl 8) or (data[off + 3].toInt() and 0xFF)
            off += 4 + words * 4
        }
        require(off <= data.size)
        return Pair(RtpHeader(seq, ts, ssrc, marker, pt, off), off)
    }

    private fun buildRtp(seq: Int, timestamp: Long, ssrc: Int, marker: Boolean,
                         pt: Int, payload: ByteArray): ByteArray {
        val header = byteArrayOf(
            0x80.toByte(),
            ((if (marker) 0x80 else 0) or pt).toByte(),
            (seq ushr 8).toByte(), seq.toByte(),
            (timestamp ushr 24).toByte(), (timestamp ushr 16).toByte(),
            (timestamp ushr 8).toByte(), timestamp.toByte(),
            (ssrc ushr 24).toByte(), (ssrc ushr 16).toByte(),
            (ssrc ushr 8).toByte(), ssrc.toByte(),
        )
        return header + payload
    }
}
