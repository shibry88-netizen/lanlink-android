package com.lanlink.app.crypto

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * LAN 首次配对：X25519 ECDH + HKDF-SHA256 + 6 位 PIN + 4 位 SAS 短认证码。
 * 依赖 Android 12+ (API 31) 内置 XDH/X25519 实现，无第三方加密库。
 */
class SessionCrypto {
    private val keyPair: KeyPair = KeyPairGenerator.getInstance("XDH").apply {
        initialize(ECGenParameterSpec("X25519"))
    }.generateKeyPair()

    /** 以 X.509 SubjectPublicKeyInfo 格式导出临时公钥，发送给被控端。 */
    fun localPublicKey(): ByteArray = keyPair.public.encoded

    data class SessionKeys(
        val pinHash: ByteArray,
        val sessionKey: ByteArray,
        val sas: String,
    )

    /** 由对端公钥、salt 与用户输入的 6 位 PIN 派生会话密钥与 SAS。 */
    fun derive(peerPublicKey: ByteArray, salt: ByteArray, pin: String): SessionKeys {
        require(pin.length == 6 && pin.all { it.isDigit() }) { "PIN 必须为 6 位数字" }
        val factory = KeyFactory.getInstance("XDH")
        val peerPublic = factory.generatePublic(X509EncodedKeySpec(peerPublicKey))
        val agreement = KeyAgreement.getInstance("XDH").apply { init(keyPair.private) }
        agreement.doPhase(peerPublic, true)
        val shared = agreement.generateSecret()

        val info = "lanlink-v1-session".toByteArray(Charsets.UTF_8)
        val prk = hkdfExtract(salt, shared + pin.toByteArray(Charsets.UTF_8))
        val okm = hkdfExpand(prk, info, 64)
        val pinHash = okm.copyOfRange(0, 32)
        val sessionKey = okm.copyOfRange(32, 64)
        val sasNum = ((okm[0].toInt() and 0xFF) shl 8) or (okm[1].toInt() and 0xFF)
        return SessionKeys(pinHash, sessionKey, String.format("%04d", sasNum % 10_000))
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (salt.isEmpty()) ByteArray(32) else salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var offset = 0
        var counter = 1
        var previous = ByteArray(0)
        while (offset < length) {
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val copy = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, copy)
            offset += copy
            counter++
        }
        return out
    }

    companion object {
        fun sha256Hex(text: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
