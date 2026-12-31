package com.lanlink.app.crypto

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** JCA 加密原语，与 Rust `crates/media/src/crypto.rs` 逐字节对齐。 */
object Primitives {
    /** AES-128-CTR：16 字节初始 counter，SunJCE 对整个 128 位 counter 大端加 1，与 Rust inc_be128 一致。 */
    fun aes128Ctr(data: ByteArray, iv: ByteArray, key: ByteArray): ByteArray {
        require(iv.size == 16 && key.size == 16)
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    fun sha1(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(data)

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmacSha256(salt, ikm)
        val out = ByteArray(length)
        var offset = 0
        var counter = 1
        var previous = ByteArray(0)
        while (offset < length) {
            val input = previous + info + counter.toByte()
            previous = hmacSha256(prk, input)
            val take = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, take)
            offset += take
            counter++
        }
        return out
    }

    /** 恒定时间比较，防止认证标签时序侧信道。 */
    fun constantTimeEq(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }

    fun parseHex(s: String): ByteArray {
        require(s.length % 2 == 0)
        return ByteArray(s.length / 2) { i ->
            s.substring(2 * i, 2 * i + 2).toInt(16).toByte()
        }
    }

    fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
}

/** 媒体通道使用的 X25519 临时密钥对（不依赖 SessionCrypto 的派生 PIN 混合）。 */
class X25519KeyPair {
    private val pair: KeyPair = KeyPairGenerator.getInstance("XDH").apply {
        initialize(ECGenParameterSpec("X25519"))
    }.generateKeyPair()

    /** 线协议交换原始 32 字节 u 坐标，与 Rust x25519() 输出一致。 */
    fun rawPublicKey(): ByteArray = pair.public.encoded.takeLast(32).toByteArray()

    fun rawShared(peerRawPublicKey: ByteArray): ByteArray {
        require(peerRawPublicKey.size == 32) { "X25519 公钥必须为 32 字节" }
        val spki = X509_PREFIX + peerRawPublicKey
        val peer = KeyFactory.getInstance("XDH").generatePublic(X509EncodedKeySpec(spki))
        val agreement = KeyAgreement.getInstance("XDH").apply { init(pair.private) }
        agreement.doPhase(peer, true)
        return agreement.generateSecret()
    }

    companion object {
        private val X509_PREFIX = Primitives.parseHex("302a300506032b656e032100")
    }
}
