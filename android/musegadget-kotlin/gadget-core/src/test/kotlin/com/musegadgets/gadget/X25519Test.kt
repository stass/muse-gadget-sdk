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
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class X25519Test {
    @Test
    fun `RFC 7748 section 5_2, the two vectors`() {
        assertEquals(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            agree(SCALAR, POINT),
        )
        assertEquals(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            agree(
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            ),
        )
    }

    @Test
    fun `RFC 7748 section 5_2, 1000 iterations`() {
        var k = "09" + "00".repeat(31)
        var u = k
        repeat(1000) { round ->
            val next = agree(k, u)
            u = k
            k = next
            if (round == 0) assertEquals("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", k)
        }
        assertEquals("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", k)
    }

    @Test
    fun `RFC 7748 section 6_1`() {
        val alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        val bob = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
        val alicePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val bobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assertEquals(alicePublic, hex(X25519.publicKey(unhex(alice))))
        assertEquals(bobPublic, hex(X25519.publicKey(unhex(bob))))
        assertEquals(shared, agree(alice, bobPublic))
        assertEquals(shared, agree(bob, alicePublic))
    }

    @Test
    fun `agrees with the Python client`() {
        val cases = Vectors.own("noise.json").objects("agreements")
        assertEquals(16, cases.size)
        for (case in cases) assertEquals(case.text("shared"), agree(case.text("private"), case.text("public")))
    }

    @Test
    fun `one scalar bit changes the result`() {
        val changed = unhex(SCALAR).also { it[1] = (it[1].toInt() xor 1).toByte() }
        assertNotEquals(agree(SCALAR, POINT), agree(hex(changed), POINT))
    }

    @Test
    fun `refuses low-order points`() {
        val points = listOf(
            "00".repeat(32),
            "01" + "00".repeat(31),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ec" + "ff".repeat(30) + "7f",
            "ed" + "ff".repeat(30) + "7f",
            "ee" + "ff".repeat(30) + "7f",
        )
        for (point in points) {
            assertEquals("low-order public key", refusal(unhex(point)))
            // The same point to X25519, but not in the list.
            val other = unhex(point).also { it[31] = (it[31].toInt() or 0x80).toByte() }
            assertEquals("all-zero shared secret", refusal(other))
        }
    }

    @Test
    fun `refuses other lengths`() {
        for (size in listOf(0, 31, 33)) {
            assertEquals("invalid public key length", refusal(ByteArray(size) { 9 }))
            assertThrows(IllegalArgumentException::class.java) { X25519.agree(ByteArray(size), unhex(POINT)) }
            assertThrows(IllegalArgumentException::class.java) { X25519.publicKey(ByteArray(size)) }
        }
    }

    private fun refusal(point: ByteArray) =
        assertThrows(NoiseException::class.java) { X25519.agree(unhex(SCALAR), point) }.message

    private fun agree(scalar: String, point: String) = hex(X25519.agree(unhex(scalar), unhex(point)))

    private companion object {
        const val SCALAR = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
        const val POINT = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
    }
}
