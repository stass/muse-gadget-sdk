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

import java.math.BigInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonTest {
    @Test
    fun `writes what Python writes and reads it back`() {
        val cases = Vectors.own("json.json").objects("cases")
        assertTrue(cases.size > 200)
        for (case in cases) {
            val python = case.text("compact")
            assertEquals(python, Json.write(Json.parse(python)))
            // The same value as Python spells it with spaces and unescaped text.
            assertEquals(python, Json.write(Json.parse(case.text("spaced"))))
        }
    }

    @Test
    fun `writes Kotlin values`() {
        val value = linkedMapOf("a" to 1, "b" to listOf(true, null, 0.5f, 0.1f, 1.0), "c" to "é\u0001")
        assertEquals("""{"a":1,"b":[true,null,0.5,0.1,1.0],"c":"\u00e9\u0001"}""", Json.write(value))
    }

    @Test
    fun `whole numbers keep every digit`() {
        assertEquals(Long.MAX_VALUE, Json.parse("9223372036854775807"))
        assertEquals(BigInteger("9223372036854775808"), Json.parse("9223372036854775808"))
        assertEquals("1".repeat(Json.MAX_INTEGER_DIGITS), Json.write(Json.parse("1".repeat(Json.MAX_INTEGER_DIGITS))))
        refused("1".repeat(Json.MAX_INTEGER_DIGITS + 1))
    }

    @Test
    fun `a repeated key keeps its last value`() {
        assertEquals(mapOf("a" to 2L), Json.parse("""{"a":1,"a":2}"""))
    }

    @Test
    fun `nesting stops at the limit`() {
        val deepest = "[".repeat(Json.MAX_DEPTH) + "]".repeat(Json.MAX_DEPTH)
        assertEquals(deepest, Json.write(Json.parse(deepest)))
        refused("[$deepest]")
        refused("""{"a":$deepest}""")
        refused("[".repeat(1_000_000))
        assertThrows(JsonException::class.java) { Json.write(listOf(Json.parse(deepest))) }
    }

    @Test
    fun `refuses what is not JSON`() {
        for (text in listOf(
            "", " ", "NaN", "Infinity", "-Infinity", "1e999", "-", "+1", "01", "1.", ".5", "1e", "tru", "nul", "'a'",
            "[1,]", "[1 2]", "[", "{", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{a:1}", "{1:1}", "1 1", "{} x", "\uFEFF{}",
            "\"", "\"a", "\"\\", "\"\\x\"", "\"\\u12\"", "\"\\u00g0\"", "\"\\u+123\"", "\"\n\"", "\u00a01", "\u0661",
            "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800x\"", "\"\\udc00\\ud800\"", "\"\ud800\"",
        )) refused(text)
        assertEquals("\ud83d\ude00", Json.parse("\"\\ud83d\\ude00\""))
    }

    @Test
    fun `lone surrogates can be replaced`() {
        val text = "\"a\\ud83d b\\ude00\\ud83d\\ude00\\ud83d\""
        assertEquals("a\ufffd b\ufffd\ud83d\ude00\ufffd", Json.parse(text, replaceLoneSurrogates = true))
        refused(text)
    }

    @Test
    fun `an object is required where one is expected`() {
        assertEquals(emptyMap<String, Any?>(), Json.parseObject(" {} "))
        assertThrows(JsonException::class.java) { Json.parseObject("[]") }
        assertThrows(JsonException::class.java) { Json.parseObject("null") }
    }

    @Test
    fun `refuses to write what JSON cannot carry`() {
        for (value in listOf(Double.NaN, Double.POSITIVE_INFINITY, Float.NaN, "\ud800", mapOf(1 to 2), Any(), 'c')) {
            assertThrows(JsonException::class.java) { Json.write(value) }
        }
    }

    @Test
    fun `an error does not quote the text`() {
        val error = assertThrows(JsonException::class.java) { Json.parse("""{"token":"secret" "x"}""") }
        assertTrue(!error.message!!.contains("secret"))
    }

    private fun refused(text: String) {
        assertThrows(text.take(20), JsonException::class.java) { Json.parse(text) }
    }
}
