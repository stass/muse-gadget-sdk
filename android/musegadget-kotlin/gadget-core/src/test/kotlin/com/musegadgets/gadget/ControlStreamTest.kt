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
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ControlStreamTest {
    private val malformed = ArrayList<Int>()
    private val decoder = ControlStreamDecoder { malformed.add(it) }

    @Test
    fun `messages equal the Python client's`() {
        val cases = Vectors.own("link.json").objects("control")
        assertEquals(4, cases.size)
        for (case in cases) {
            val message = Json.parseObject(case.text("json"))
            assertEquals(case.text("framed"), hex(ControlStream.encode(message)))
            assertEquals(listOf(message), feed(case.hex("framed")))
        }
        // All of them in one piece, and then byte by byte.
        val whole = unhex(cases.joinToString("") { it.text("framed") })
        val messages = cases.map { Json.parseObject(it.text("json")) }
        assertEquals(messages, feed(whole))
        assertEquals(messages, whole.flatMap { feed(byteArrayOf(it)) })
    }

    @Test
    fun `a length over the limit after two good messages`() {
        val tooLong = prefix(ControlStream.MAX_INBOUND_BYTES + 1)
        decoder.add(framed("""{"n":1}""") + framed("""{"n":2}""") + tooLong + framed("""{"n":3}"""))
        assertEquals(mapOf("n" to 1L), decoder.next())
        assertEquals(mapOf("n" to 2L), decoder.next())
        repeat(2) {
            val error = assertThrows(ControlStreamException::class.java) { decoder.next() }
            assertEquals("control message too large: 4194305 bytes", error.message)
        }
    }

    @Test
    fun `a length is unsigned`() {
        decoder.add(prefix(-1))
        val error = assertThrows(ControlStreamException::class.java) { decoder.next() }
        assertEquals("control message too large: 4294967295 bytes", error.message)
    }

    @Test
    fun `the largest inbound message`() {
        val text = """{"a":"${"x".repeat(ControlStream.MAX_INBOUND_BYTES - 8)}"}"""
        assertEquals(ControlStream.MAX_INBOUND_BYTES, text.length)
        val whole = framed(text) + framed("{}")
        val pieces = (whole.indices step 60_000).map { whole.copyOfRange(it, minOf(it + 60_000, whole.size)) }
        val lengths = pieces.flatMap(::feed).map { (it["a"] as String?)?.length }
        assertEquals(listOf(ControlStream.MAX_INBOUND_BYTES - 8, null), lengths)
    }

    @Test
    fun `the largest outbound message`() {
        fun message(size: Int) = mapOf("a" to "x".repeat(size - ControlStream.PREFIX_BYTES - 8))
        assertEquals(ControlStream.MAX_OUTBOUND_BYTES, ControlStream.encode(message(ControlStream.MAX_OUTBOUND_BYTES)).size)
        assertThrows(IllegalArgumentException::class.java) {
            ControlStream.encode(message(ControlStream.MAX_OUTBOUND_BYTES + 1))
        }
    }

    @Test
    fun `what is not a message is passed over`() {
        val tooDeep = "[".repeat(Json.MAX_DEPTH + 1) + "]".repeat(Json.MAX_DEPTH + 1)
        val data = framed("") + framed("{") + framed("[1]") + framed("\"\u00e9\"".toByteArray(Charsets.ISO_8859_1)) +
            framed(tooDeep) + framed("null") + framed("""{"ok":true}""")
        assertEquals(listOf(mapOf("ok" to true)), feed(data))
        assertEquals(listOf(1, 3, 130), malformed)
    }

    @Test
    fun `a message with half an emoji still arrives`() {
        decoder.add(framed("""{"id":"1","note":"hi \ud83d"}"""))
        assertEquals(mapOf("id" to "1", "note" to "hi \ufffd"), decoder.next())
    }

    @Test
    fun `a message cut short stays waiting`() {
        val data = framed("""{"ok":true}""")
        for (size in 0 until data.size) assertTrue(ControlStreamDecoder().run { add(data.copyOf(size)); next() } == null)
    }

    @Test
    fun `more data is refused while messages wait`() {
        decoder.add(framed("{}"))
        decoder.next()
        assertThrows(IllegalStateException::class.java) { decoder.add(ByteArray(0)) }
        assertNull(decoder.next())
        decoder.add(ByteArray(0))
    }

    @Test(timeout = 20_000)
    fun `small pieces and small messages take linear time`() {
        assertTrue(feed(ByteArray(16 * 1024 * 1024)).isEmpty())
        feed(prefix(ControlStream.MAX_INBOUND_BYTES))
        repeat(ControlStream.MAX_INBOUND_BYTES - 1) {
            decoder.add(byteArrayOf(0))
            assertNull(decoder.next())
        }
        assertTrue(malformed.isEmpty())
        assertTrue(feed(byteArrayOf(0)).isEmpty())
        assertEquals(listOf(ControlStream.MAX_INBOUND_BYTES), malformed)
    }

    private fun feed(data: ByteArray): List<Map<String, Any?>> {
        decoder.add(data)
        return generateSequence(decoder::next).toList()
    }

    private fun framed(text: String) = framed(text.toByteArray())

    private fun framed(data: ByteArray) = prefix(data.size) + data

    private fun prefix(length: Int) = ByteArray(4) { (length shr (8 * it)).toByte() }
}
