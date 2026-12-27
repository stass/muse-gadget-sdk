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
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class BleFramingTest {
    @Test
    fun `packets are those of the Linux client and come back together`() {
        for (case in Vectors.own("framing.json").objects("cases")) {
            val data = case.hex("data")
            val packets = BleFraming.encode(data, (case["mtu"] as Long).toInt())
            assertEquals(case["packets"], packets.map(::hex))
            val assembler = ChunkAssembler()
            packets.dropLast(1).forEach { assertNull(assembler.feed(it)) }
            assertArrayEquals(data, assembler.feed(packets.last()))
        }
    }

    @Test
    fun `a message of more than 255 chunks is refused`() {
        assertEquals(255, BleFraming.encode(ByteArray(255 * 17)).size)
        assertThrows(IllegalArgumentException::class.java) { BleFraming.encode(ByteArray(255 * 17 + 1)) }
    }

    @Test
    fun `an MTU too small for a fragment counts as 23`() {
        for (mtu in 0..6) assertEquals(20, BleFraming.encode(ByteArray(100), mtu).first().size)
        assertEquals(4, BleFraming.encode(ByteArray(100), 7).first().size)
    }

    @Test
    fun `a plain write passes through`() {
        for (text in listOf("7b7d", "", "fe", "fe00")) assertEquals(text, feed(ChunkAssembler(), text))
    }

    @Test
    fun `swapped chunks give no message, and the next message still arrives`() {
        val assembler = ChunkAssembler()
        for (packet in listOf("fe0003aa", "fe0203cc", "fe0103bb")) assertNull(feed(assembler, packet))
        assertNull(feed(assembler, "fe0002aa"))
        assertEquals("aabb", feed(assembler, "fe0102bb"))
    }

    @Test
    fun `index zero starts again`() {
        val assembler = ChunkAssembler()
        for (packet in listOf("fe0003aa", "fe0103bb", "fe000311", "fe010322")) assertNull(feed(assembler, packet))
        assertEquals("112233", feed(assembler, "fe020333"))
    }

    @Test
    fun `a changed total discards the message`() {
        val assembler = ChunkAssembler()
        for (packet in listOf("fe0003aa", "fe0104bb", "fe0203cc")) assertNull(feed(assembler, packet))
    }

    @Test
    fun `a total of zero and an index past the total are ignored`() {
        val assembler = ChunkAssembler()
        for (packet in listOf("fe0000aa", "fe0100aa", "fe0502aa")) assertNull(feed(assembler, packet))
    }

    @Test
    fun `a message over the limit is discarded`() {
        fun send(size: Int): ByteArray? {
            val assembler = ChunkAssembler()
            return BleFraming.encode(ByteArray(size), 185).map(assembler::feed).last()
        }
        assertEquals(8192, send(8192)?.size)
        assertNull(send(8193))
    }

    private fun feed(assembler: ChunkAssembler, packet: String): String? = assembler.feed(unhex(packet))?.let(::hex)
}
