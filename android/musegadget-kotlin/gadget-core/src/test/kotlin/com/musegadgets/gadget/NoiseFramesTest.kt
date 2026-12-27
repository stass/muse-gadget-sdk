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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class NoiseFramesTest {
    private var now = 0L
    private val assembler = NoiseAssembler { now }

    @Test
    fun `sizes around the chunk limit`() {
        val chunk = NoiseFrames.MAX_CHUNK_BYTES
        for ((size, count) in mapOf(0 to 1, 1 to 1, chunk to 1, chunk + 1 to 2, 256 * chunk to 256)) {
            val message = ByteArray(size) { (it * 31 + (it shr 8)).toByte() }
            val frames = NoiseFrames.encode(message, 5)
            assertEquals(count, frames.size)
            frames.dropLast(1).forEach { assertNull(assembler.add(it)) }
            assertArrayEquals(message, assembler.add(frames.last()))
        }
        val error = assertThrows(NoiseException::class.java) { NoiseFrames.encode(ByteArray(256 * chunk + 1), 5) }
        assertEquals("a message of 16765185 bytes is too large to send", error.message)
    }

    @Test
    fun `chunks in any order, with messages mixed`() {
        val messages = List(2) { id -> ByteArray(3 * NoiseFrames.MAX_CHUNK_BYTES) { (it / 1000 + id).toByte() } }
        val (first, second) = messages.mapIndexed { id, message -> NoiseFrames.encode(message, id.toLong()) }
        for (frame in listOf(first[2], second[1], first[0], second[0])) assertNull(assembler.add(frame))
        assertArrayEquals(messages[0], assembler.add(first[1]))
        assertArrayEquals(messages[1], assembler.add(second[2]))
    }

    @Test
    fun `an empty frame is an empty message`() {
        assertEquals(0, assembler.add(ByteArray(0))!!.size)
    }

    @Test
    fun `the chunk count limit`() {
        assertNull(assembler.add(frame(1, 255, 256)))
        assertEquals("invalid chunk count", refusal(frame(2, 0, 257)))
        assertEquals("invalid chunk count", refusal(frame(2, 0, 0xffffffffL)))
        assertEquals("invalid chunk count", refusal(unhex("1800")))
        assertEquals("uint32 out of range", refusal(frame(2, 0, 0x100000000L)))
    }

    @Test
    fun `the chunk index limit`() {
        assertNull(assembler.add(frame(1, 1, 2)))
        assertEquals("chunk index out of range", refusal(frame(2, 2, 2)))
        assertEquals("chunk index out of range", refusal(frame(2, 0xffffffffL, 2)))
    }

    @Test
    fun `the chunk size limit`() {
        assertNotNull(assembler.add(frame(1, 0, 1, NoiseFrames.MAX_CHUNK_BYTES)))
        assertEquals("chunk too large", refusal(frame(1, 0, 1, NoiseFrames.MAX_CHUNK_BYTES + 1)))
    }

    @Test
    fun `a repeated chunk, or another count, is refused`() {
        assembler.add(frame(1, 0, 3))
        assertEquals("repeated chunk", refusal(frame(1, 0, 3)))
        assertEquals("chunk count changed", refusal(frame(1, 1, 2)))
    }

    @Test
    fun `the limit of messages at once`() {
        for (id in 1L..15) assertNull(assembler.add(frame(id, 0, 2)))
        assertNotNull(assembler.add(frame(16, 0, 1)))
        assertNull(assembler.add(frame(16, 0, 2)))
        assertEquals("too many messages under way", refusal(frame(17, 0, 2)))
    }

    @Test
    fun `a message that finishes makes room`() {
        for (id in 1L..16) assembler.add(frame(id, 0, 2))
        assertNotNull(assembler.add(frame(3, 1, 2)))
        assertNull(assembler.add(frame(17, 0, 2)))
    }

    @Test
    fun `the time limit counts from the first chunk`() {
        now = -5
        assembler.add(frame(1, 0, 3))
        now += NoiseFrames.PENDING_MILLIS
        assertNull(assembler.add(frame(1, 1, 3)))
        assertNotNull(assembler.add(frame(1, 2, 3)))

        assembler.add(frame(1, 0, 3))
        now += NoiseFrames.PENDING_MILLIS
        assembler.add(frame(1, 1, 3))
        now++
        assertNull(assembler.add(frame(1, 2, 3)))
        assertNull(assembler.add(frame(1, 1, 3)))
    }

    @Test
    fun `messages past their time make room`() {
        for (id in 1L..16) assembler.add(frame(id, 0, 2))
        now += NoiseFrames.PENDING_MILLIS + 1
        for (id in 17L..32) assertNull(assembler.add(frame(id, 0, 2)))
        assertEquals("too many messages under way", refusal(frame(33, 0, 2)))
    }

    @Test
    fun `the limit of bytes under way`() {
        val chunk = NoiseFrames.MAX_CHUNK_BYTES
        for (index in 0L until 255) assertNull(assembler.add(frame(1, index, 256, chunk)))
        val rest = NoiseFrames.MAX_PENDING_BYTES - 255 * chunk
        assertNull(assembler.add(frame(2, 0, 3, chunk)))
        assertNull(assembler.add(frame(3, 0, 2, rest - chunk)))
        assertNull(assembler.add(frame(4, 0, 2, 0)))
        assertEquals("messages under way are too large", refusal(frame(2, 1, 3, 1)))
    }

    private fun frame(id: Long, index: Long, total: Long, size: Int = 1): ByteArray =
        ProtoWriter().varint(1, id).varint(2, index).varint(3, total).bytes(4, ByteArray(size)).toByteArray()

    private fun refusal(frame: ByteArray): String? =
        assertThrows(NoiseException::class.java) { assembler.add(frame) }.message
}
