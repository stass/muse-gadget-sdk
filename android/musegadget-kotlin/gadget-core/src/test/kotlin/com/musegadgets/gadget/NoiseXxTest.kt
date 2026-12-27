// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package com.musegadgets.gadget

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class NoiseXxTest {
    /** Noise_XX_25519_AESGCM_SHA256 of cacophony's vectors/cacophony.txt. */
    @Test
    fun `split leaves no secret behind`() {
        val state = NoiseSymmetricState(ByteArray(0))
        state.mixKey(ByteArray(32) { 7 })
        val text = byteArrayOf(1, 2, 3)
        assertEquals(text.size + Noise.TAG_BYTES, state.encryptAndHash(text).size)
        val used = List(2) { state.split() }.map { it.first.encrypt(text).toList() }
        assertNotEquals(used[0], used[1]) // The second split has nothing left of the first one's chaining key.
        state.clear()
        assertArrayEquals(ByteArray(Noise.HASH_BYTES), state.hash)
        assertArrayEquals(text, state.encryptAndHash(text))
    }

    @Test
    fun `the cacophony vector`() {
        val prologue = unhex("4a6f686e2047616c74")
        val initiator = initiator(
            ephemeral = "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
            static = "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1",
            prologue = prologue,
        )
        val responderStatic = unhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")
        val responder = NoiseXxResponder(
            prologue,
            ephemeral = unhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"),
            static = responderStatic,
        )
        val payloads = listOf("4c756477696720766f6e204d69736573", "4d757272617920526f746862617264", "462e20412e20486179656b")

        val message1 = initiator.writeMessage1(unhex(payloads[0]))
        assertEquals(
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
            hex(message1),
        )
        assertEquals(payloads[0], hex(responder.readMessage1(message1)))

        val message2 = responder.writeMessage2(unhex(payloads[1]))
        assertEquals(
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843757117acceb05bd7a45733bc22015c97a9d0cbaf41b80" +
                "446d5988ff5127235d76b79eade70f473d6a4ef521fdcbeda5340d01e028ba793fc059f2724a83af05f12dda0448a7621a926b379" +
                "a92477fd",
            hex(message2),
        )
        assertNull(initiator.remoteStaticKey)
        assertEquals(payloads[1], hex(initiator.readMessage2(message2)))
        assertArrayEquals(X25519.publicKey(responderStatic), initiator.remoteStaticKey)

        val message3 = initiator.writeMessage3(unhex(payloads[2]))
        assertEquals(
            "c90f1cf77eba4e50edb038991565e36c9758943a989229b6051244dc4fbecb6946744b401af2ee1a5881b65fbb87fd07cb6a328ececc9" +
                "ce6ce84c399dc332d4fd521fa4bb7f467ce909395",
            hex(message3),
        )
        assertEquals(payloads[2], hex(responder.readMessage3(message3)))

        val hash = "1b7aefb1125762aa21a252890d00af54519638b76437444538f9a52f21e2e0dc"
        assertEquals(hash, hex(initiator.handshakeHash()))
        assertEquals(hash, hex(responder.handshakeHash))

        val gadget = initiator.split()
        val vm = responder.split()
        for ((from, to, texts) in listOf(
            Triple(vm.send, gadget.receive, "4361726c204d656e676572" to "bc3fa77f6aca3e8466d7dc6bea10013e88a6a29add5132b461806c"),
            Triple(
                gadget.send, vm.receive,
                "4a65616e2d426170746973746520536179" to "250b01074cdfe0df2ecf8ccbf1737b15a2ddb5b52fd9a396604e9c793cee3b3bb9",
            ),
            Triple(
                vm.send, gadget.receive,
                "457567656e2042f6686d20766f6e2042617765726b" to
                    "449d4d433b3cdc3d02bf6fc881774b9df54366ebcffb9689bb13f14709822cd7ef42bcdb4d",
            ),
        )) {
            assertEquals(texts.second, hex(from.encrypt(unhex(texts.first))))
            assertEquals(texts.first, hex(to.decrypt(unhex(texts.second))))
        }
    }

    @Test
    fun `handshakes equal the Python client's`() {
        val cases = Vectors.own("noise.json").objects("handshakes")
        assertEquals(3, cases.size)
        for (case in cases) {
            val initiator = initiator(case.text("initiator_ephemeral"), case.text("initiator_static"))
            val responder = NoiseXxResponder(
                ephemeral = case.hex("responder_ephemeral"), static = case.hex("responder_static"),
            )
            assertEquals(case.text("message1"), hex(initiator.writeMessage1()))
            responder.readMessage1(case.hex("message1"))
            assertEquals(case.text("message2"), hex(responder.writeMessage2(case.hex("payload"))))
            assertEquals(case.text("payload"), hex(initiator.readMessage2(case.hex("message2"))))
            assertEquals(case.text("message3"), hex(initiator.writeMessage3()))
            assertEquals(0, responder.readMessage3(case.hex("message3")).size)
            assertEquals(case.text("hash"), hex(initiator.handshakeHash()))
            val ciphers = initiator.split()
            for (message in case.objects("sent")) {
                assertEquals(message.text("sealed"), hex(ciphers.send.encrypt(message.hex("text"))))
            }
            for (message in case.objects("received")) {
                assertEquals(message.text("text"), hex(ciphers.receive.decrypt(message.hex("sealed"))))
            }
        }
    }

    @Test
    fun `any changed bit of message 2 kills the handshake`() {
        val case = Vectors.own("noise.json").objects("handshakes")[1]
        val good = case.hex("message2")
        for (bit in 0 until good.size * 8) {
            // X25519 ignores the top bit of the ephemeral key, but the transcript hash does not.
            val bad = good.copyOf().also { it[bit / 8] = (it[bit / 8].toInt() xor (1 shl bit % 8)).toByte() }
            val initiator = initiator(case.text("initiator_ephemeral"), case.text("initiator_static"))
            initiator.writeMessage1()
            assertEquals("decrypt failed", refusal { initiator.readMessage2(bad) })
            assertDead(initiator)
            assertEquals("handshake is dead", refusal { initiator.readMessage2(good) })
        }
    }

    @Test
    fun `a short message 2 kills the handshake`() {
        val case = Vectors.own("noise.json").objects("handshakes")[0]
        val good = case.hex("message2")
        assertEquals(Noise.MIN_MESSAGE_2_BYTES, good.size)
        for (size in listOf(0, 32, good.size - 1)) {
            val initiator = NoiseXxInitiator()
            initiator.writeMessage1()
            assertEquals("message 2 too short", refusal { initiator.readMessage2(good.copyOf(size)) })
            assertDead(initiator)
        }
    }

    @Test
    fun `a low-order ephemeral key kills the handshake`() {
        val initiator = NoiseXxInitiator()
        initiator.writeMessage1()
        assertEquals("low-order public key", refusal { initiator.readMessage2(ByteArray(Noise.MIN_MESSAGE_2_BYTES)) })
        assertDead(initiator)
    }

    @Test
    fun `a low-order static key kills the handshake`() {
        val initiator = NoiseXxInitiator()
        val message1 = initiator.writeMessage1()
        // A responder that seals a zero static key correctly.
        val symmetric = NoiseSymmetricState(ByteArray(0))
        val ephemeral = X25519.generatePrivateKey()
        val public = X25519.publicKey(ephemeral)
        symmetric.mixHash(message1)
        symmetric.mixHash(ByteArray(0))
        symmetric.mixHash(public)
        symmetric.mixKey(X25519.agree(ephemeral, message1))
        val message2 = public + symmetric.encryptAndHash(ByteArray(32)) + ByteArray(16)
        assertEquals("low-order public key", refusal { initiator.readMessage2(message2) })
        assertDead(initiator)
    }

    @Test
    fun `an error from the key source kills the handshake`() {
        val initiator = NoiseXxInitiator { throw IllegalStateException("no randomness") }
        assertThrows(IllegalStateException::class.java) { initiator.writeMessage1() }
        assertDead(initiator)
    }

    @Test
    fun `a call out of order is refused and changes nothing`() {
        val initiator = NoiseXxInitiator()
        val responder = NoiseXxResponder()
        val steps = listOf<() -> Any>(
            { responder.readMessage1(initiator.writeMessage1()) },
            { initiator.readMessage2(ByteArray(200)) },
            { initiator.writeMessage3() },
            { initiator.split() },
        )
        fun refuseAllBut(next: Int) = steps.forEachIndexed { index, step ->
            if (index != next) assertEquals("handshake step out of order", refusal(step))
        }
        refuseAllBut(0)
        assertEquals("handshake step out of order", refusal(initiator::handshakeHash))
        steps[0]()
        refuseAllBut(1)
        initiator.readMessage2(responder.writeMessage2())
        refuseAllBut(2)
        responder.readMessage3(initiator.writeMessage3())
        refuseAllBut(3)
        val gadget = initiator.split()
        refuseAllBut(-1)
        assertNull(initiator.remoteStaticKey)
        assertEquals("handshake step out of order", refusal(initiator::handshakeHash))
        assertEquals("01", hex(responder.split().receive.decrypt(gadget.send.encrypt(byteArrayOf(1)))))
    }

    @Test
    fun `a destroyed handshake is dead`() {
        val initiator = NoiseXxInitiator()
        val responder = NoiseXxResponder()
        responder.readMessage1(initiator.writeMessage1())
        initiator.readMessage2(responder.writeMessage2())
        assertNotNull(initiator.remoteStaticKey)
        initiator.writeMessage3()
        initiator.destroy()
        assertDead(initiator)
    }

    @Test
    fun `each handshake has new keys`() {
        val first = NoiseXxInitiator().writeMessage1()
        assertEquals(32, first.size)
        assertFalse(first.contentEquals(NoiseXxInitiator().writeMessage1()))
    }

    @Test
    fun `nonces and associated data equal the Python client's`() {
        val cases = Vectors.own("noise.json").objects("ciphers")
        assertEquals(5, cases.size)
        for (case in cases) {
            val nonce = (case.getValue("nonce") as Number).toLong()
            val sealed = NoiseCipher(case.hex("key"), nonce).encrypt(case.hex("text"), case.hex("ad"))
            assertEquals(case.text("sealed"), hex(sealed))
            assertEquals(case.text("text"), hex(NoiseCipher(case.hex("key"), nonce).decrypt(sealed, case.hex("ad"))))
            assertEquals("decrypt failed", refusal { NoiseCipher(case.hex("key"), nonce).decrypt(sealed) })
            val other = if (nonce == 0L) 1 else nonce - 1
            assertEquals("decrypt failed", refusal { NoiseCipher(case.hex("key"), other).decrypt(sealed, case.hex("ad")) })
        }
    }

    @Test
    fun `a cipher stops when its nonces run out`() {
        val last = Noise.NONCE_LIMIT - 1
        val sender = NoiseCipher(ByteArray(32), last)
        val receiver = NoiseCipher(ByteArray(32), last)
        val sealed = sender.encrypt(byteArrayOf(1))
        receiver.decrypt(sealed)
        assertEquals("nonces exhausted", refusal { sender.encrypt(byteArrayOf(1)) })
        assertEquals("nonces exhausted", refusal { receiver.decrypt(sealed) })
        assertEquals("cipher is dead after a failure", refusal { sender.encrypt(byteArrayOf(1)) })
    }

    @Test
    fun `a failed decrypt kills the cipher`() {
        val key = ByteArray(32) { 7 }
        val good = NoiseCipher(key).encrypt(byteArrayOf(1, 2, 3))
        val changed = good.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        for (bad in listOf(changed, good.copyOf(good.size - 1), good.copyOf(15), ByteArray(0))) {
            val cipher = NoiseCipher(key)
            assertEquals("decrypt failed", refusal { cipher.decrypt(bad) })
            assertEquals("cipher is dead after a failure", refusal { cipher.decrypt(good) })
        }
        val replayed = NoiseCipher(key)
        replayed.decrypt(good)
        assertEquals("decrypt failed", refusal { replayed.decrypt(good) })
    }

    private fun initiator(ephemeral: String, static: String, prologue: ByteArray = ByteArray(0)): NoiseXxInitiator {
        val keys = listOf(ephemeral, static).iterator()
        return NoiseXxInitiator(prologue) { unhex(keys.next()) }
    }

    private fun assertDead(initiator: NoiseXxInitiator) {
        for (step in listOf<() -> Any>(
            { initiator.writeMessage1() }, { initiator.readMessage2(ByteArray(200)) }, { initiator.writeMessage3() },
            { initiator.split() }, { initiator.handshakeHash() },
        )) assertEquals("handshake is dead", refusal(step))
        assertNull(initiator.remoteStaticKey)
    }

    private fun refusal(action: () -> Any): String? = assertThrows(NoiseException::class.java) { action() }.message
}
