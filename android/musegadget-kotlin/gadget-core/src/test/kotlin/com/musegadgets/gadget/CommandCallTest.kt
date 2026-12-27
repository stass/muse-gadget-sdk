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

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import kotlin.random.Random
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** What an app's own tests make: see [CommandCall.forTest]. */
class CommandCallTest {
    @Test
    fun `a call for a test gives its parameters as one from Muse does`() {
        val call = CommandCall.forTest(
            mapOf("int" to 5, "float" to 0.5f, "huge" to BigInteger.TEN.pow(30), "none" to null, "list" to listOf(1, null)),
            unknown = setOf("colour"), name = "lamp.set",
        )
        assertEquals(5, call.int("int"))
        assertEquals(5L, call.long("int"))
        assertEquals(0.5, call.double("float"), 0.0)
        assertThrows(IllegalArgumentException::class.java) { call.int("huge") }
        assertNull(call.stringOrNull("none"))
        assertEquals(listOf(1L, null), call.list("list"))
        assertEquals(setOf("colour"), call.unknown)
        assertEquals("lamp.set", call.name)
        assertThrows(IllegalArgumentException::class.java) { CommandCall.forTest(mapOf("p" to Any())) }
    }

    @Test
    fun `its files are fetched like Muse's`() = runBlocking {
        val large = Random(1).nextBytes(2 * CallFiles.RANGE_BYTES + 100)
        val files = mapOf("a b/large.png" to large, "/empty" to ByteArray(0), "secret" to ByteArray(5))
        val call = CommandCall.forTest(files = files, refusedFiles = setOf("secret"))
        val into = ByteArrayOutputStream()
        assertEquals(large.size.toLong(), (call.files.fetch("/a b/large.png", into, 2_000_000) as FetchResult.Ok).bytes)
        assertArrayEquals(large, into.toByteArray())
        assertEquals(0L, (call.files.fetch("empty", into, 0) as FetchResult.Ok).bytes)
        assertEquals(FetchResult.Refused, call.files.fetch("secret", into, 100))
        suspend fun failure(path: String) = (call.files.fetch(path, into, 1_000_000) as FetchResult.Failed).kind
        assertEquals(FetchFailure.TooLarge, failure("a b/large.png"))
        assertEquals(FetchFailure.NotFound, failure("other"))
        assertEquals(FetchFailure.BadPath, failure("../other"))
        for (path in listOf("", "../x")) {
            assertThrows(IllegalArgumentException::class.java) { CommandCall.forTest(files = mapOf(path to ByteArray(0))) }
        }
    }

    @Test
    fun `a test sees what a handler answered`() {
        val ok = CommandResult.ok(mapOf("on" to true))
        assertEquals(mapOf("on" to true) to null, ok.payload to ok.error)
        val error = CommandResult.error("too hot")
        assertEquals(null to "too hot", error.payload to error.error)
    }
}
