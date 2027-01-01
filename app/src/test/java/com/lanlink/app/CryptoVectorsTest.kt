package com.lanlink.app

import com.lanlink.app.crypto.Primitives
import com.lanlink.app.media.DtlsSrtpChannel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoVectorsTest {
    @Test
    fun primitivesPassStandardVectors() {
        // 修复前 selfTest 用零 IV + 非零明文校验 ECB 向量，在任何 JVM/Android 上都会失败并导致启动闪退
        assertTrue(DtlsSrtpChannel.selfTest())
    }

    @Test
    fun aesCtrZeroPlaintextWithFipsCounterBlock() {
        val key = Primitives.parseHex("000102030405060708090a0b0c0d0e0f")
        val out = Primitives.aes128Ctr(
            ByteArray(16),
            Primitives.parseHex("00112233445566778899aabbccddeeff"),
            key,
        )
        assertEquals("69c4e0d86a7b0430d8cdb78070b4c55a", Primitives.toHex(out))

        val wrong = Primitives.aes128Ctr(
            Primitives.parseHex("00112233445566778899aabbccddeeff"),
            ByteArray(16),
            key,
        )
        assertFalse(Primitives.toHex(wrong) == "69c4e0d86a7b0430d8cdb78070b4c55a")
    }
}
