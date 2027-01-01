package com.lanlink.app.crypto

import java.math.BigInteger

/**
 * 纯 Kotlin 的 RFC 7748 X25519（Curve25519 Montgomery ladder），与 Rust `crates/media/src/crypto.rs` 逐字节一致。
 * 不依赖 Android 平台的 JCA XDH 提供者（各版本对 AlgorithmParameterSpec 支持不一致，
 * 部分机型会抛 "No AlgorithmParameterSpec classes are supported"），minSdk 31 及以上通用。
 */
object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT: ByteArray = ByteArray(32).also { it[0] = 9 }

    /** RFC 7748 §5：clamp 私钥标量。 */
    fun clamp(privateRaw: ByteArray): ByteArray {
        require(privateRaw.size == 32) { "X25519 私钥必须为 32 字节" }
        val k = privateRaw.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        return k
    }

    /** 由 32 字节私钥计算 32 字节公钥（u 坐标，小端）。 */
    fun publicKey(privateRaw: ByteArray): ByteArray = scalarMult(privateRaw, BASE_POINT)

    /** 由 32 字节私钥与对端 32 字节公钥计算 32 字节共享密钥（小端），结果与 RFC 7748 一致。 */
    fun sharedSecret(privateRaw: ByteArray, peerPublicRaw: ByteArray): ByteArray {
        require(peerPublicRaw.size == 32) { "X25519 公钥必须为 32 字节" }
        return scalarMult(privateRaw, peerPublicRaw)
    }

    private fun scalarMult(privateRaw: ByteArray, peerPublicRaw: ByteArray): ByteArray {
        val k = clamp(privateRaw)
        val x1 = decodeU(peerPublicRaw)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = (k[t ushr 3].toInt() ushr (t and 7)) and 1
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val t1 = da.add(cb).mod(P)
            x3 = t1.multiply(t1).mod(P)
            val t2 = da.subtract(cb).mod(P)
            val t3 = t2.multiply(t2).mod(P)
            z3 = x1.multiply(t3).mod(P)
            x2 = aa.multiply(bb).mod(P)
            val t4 = aa.add(A24.multiply(e)).mod(P)
            z2 = e.multiply(t4).mod(P)
        }
        if (swap != 0) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }
        val res = x2.multiply(z2.mod(P).modInverse(P)).mod(P)
        return encodeU(res)
    }

    /** 小端 32 字节 → 正整数，仅屏蔽最高位 bit255（RFC 7748 decodeUCoordinate）。 */
    private fun decodeU(bytes: ByteArray): BigInteger {
        require(bytes.size == 32) { "X25519 公钥必须为 32 字节" }
        val masked = bytes.copyOf()
        masked[31] = (masked[31].toInt() and 0x7F).toByte()
        val be = ByteArray(32) { i -> masked[31 - i] }
        return BigInteger(1, be)
    }

    /** 正整数（< p）→ 小端 32 字节。 */
    private fun encodeU(x: BigInteger): ByteArray {
        val be = x.mod(P).toByteArray() // 大端，可能带 1 个前导 0 符号字节
        val out = ByteArray(32)
        val n = be.size
        for (i in 0 until minOf(n, 32)) {
            out[i] = be[n - 1 - i]
        }
        return out
    }
}
