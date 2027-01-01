package com.lanlink.app

import com.lanlink.app.crypto.Primitives
import com.lanlink.app.crypto.X25519
import com.lanlink.app.crypto.X25519KeyPair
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

    @Test
    fun x25519MatchesRfc7748Vectors() {
        val alicePriv = Primitives.parseHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val bobPriv = Primitives.parseHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPub = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assertEquals(alicePub, Primitives.toHex(X25519.publicKey(alicePriv)))
        assertEquals(bobPub, Primitives.toHex(X25519.publicKey(bobPriv)))
        assertEquals(shared, Primitives.toHex(X25519.sharedSecret(alicePriv, Primitives.parseHex(bobPub))))
        assertEquals(shared, Primitives.toHex(X25519.sharedSecret(bobPriv, Primitives.parseHex(alicePub))))
    }

    @Test
    fun x25519KeyPairsAgreeOnSharedSecret() {
        val a = X25519KeyPair()
        val b = X25519KeyPair()
        assertEquals(32, a.rawPublicKey().size)
        assertEquals(
            Primitives.toHex(a.rawShared(b.rawPublicKey())),
            Primitives.toHex(b.rawShared(a.rawPublicKey())),
        )
    }
}
