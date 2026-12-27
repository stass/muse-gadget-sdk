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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/** The platform's own cryptography, which the core's tests on a JVM do not reach. */
class CryptoOnDeviceTest {
    @Test
    fun p256KeysAgree() {
        val (one, other) = List(2) { P256.generate() }
        val secrets = listOf(one to other, other to one).map { (own, peer) ->
            P256.agree(own.private, P256.decodePoint(P256.encodePoint(peer.public as java.security.interfaces.ECPublicKey)))
        }
        assertEquals(32, secrets[0].size)
        assertEquals(secrets[0].toList(), secrets[1].toList())
    }

    @Test
    fun noiseCipherOpensWhatItSeals() {
        val key = ByteArray(32) { it.toByte() }
        val sealed = NoiseCipher(key).encrypt(byteArrayOf())
        assertEquals(16, sealed.size)
        assertEquals(0, NoiseCipher(key).decrypt(sealed).size)
        sealed[0] = (sealed[0].toInt() xor 1).toByte()
        assertFalse(runCatching { NoiseCipher(key).decrypt(sealed) }.isSuccess)
    }
}
