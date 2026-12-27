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
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Commands that fetch files from tools/vm.py, a VM made from the Linux client's own code. */
class CallFilesTest {
    @get:Rule val folder = TemporaryFolder()
    private val logged = ArrayList<String>()
    private val reasons = ArrayList<String>()

    @Before
    fun `Python has what the VM needs`() = PythonTool.requirePackages("cryptography", "websockets")

    @After
    fun `nothing of a path or a file was told`() {
        assertEquals(emptyList<String>(), LinkHarness.leaks(logged))
        assertEquals(emptyList<String>(), (logged + reasons).filter { SECRET in it || "fs/raw" in it || "xxx" in it })
    }

    private fun content(size: Int, seed: Int = size) = Random(seed).nextBytes(size)

    private fun local(bytes: ByteArray): String = folder.newFile().apply { writeBytes(bytes) }.path

    /** A gadget with one command, which runs what [start] gives it. */
    private inner class Gadget(val vm: PythonVm, scope: CoroutineScope) {
        private val blocks = ConcurrentHashMap<Long, suspend (CallFiles) -> Unit>()
        private val ids = AtomicInteger()
        val link = LinkHarness(vm, listOf(
            Command("test.run", "x", mapOf("n" to Param.integer("x"))) {
                blocks.getValue(it.long("n"))(it.files)
                CommandResult.ok()
            },
        ))
        val end: Deferred<LinkEnd> = link.start(scope)

        init {
            link.awaitRegistered()
            link.awaitNamed()
        }

        fun <T> start(timeoutMillis: Long = 60_000, block: suspend (CallFiles) -> T): Deferred<T> {
            val result = CompletableDeferred<T>()
            val n = ids.incrementAndGet().toLong()
            blocks[n] = {
                try {
                    result.complete(block(it))
                } catch (error: Throwable) {
                    result.completeExceptionally(error)
                    throw error
                }
            }
            vm.invoke("$n", "test.run", mapOf("n" to n), "timeout_ms" to timeoutMillis)
            return result
        }

        /** What the fetch gave, what it wrote, and the ranges it asked for, each as the Linux client would. */
        suspend fun fetch(path: String = PATH, maxBytes: Long = MAX): Fetched {
            val into = ByteArrayOutputStream()
            val result = start { it.fetch(path, into, maxBytes) }.await()
            if (result is FetchResult.Failed) reasons += result.reason
            val requests = vm.until("message").dropLast(1).filter { it["event"] != "reset" }
            for (request in requests) assertEquals("$request", true, request["as_expected"])
            return Fetched(result, into.toByteArray(), requests.map { it["range"] as String }, requests.map { it["path"] })
        }
    }

    private class Fetched(result: FetchResult, val bytes: ByteArray, val ranges: List<String>, val paths: List<Any?>) {
        val outcome = describe(result)
    }

    private fun runs(
        files: Map<String, String>,
        answers: List<Map<String, Any?>?> = emptyList(),
        test: suspend CoroutineScope.(Gadget) -> Unit,
    ) = PythonVm("files" to files, "answers" to answers).use { vm ->
        runBlocking {
            withTimeout(60_000) {
                val gadget = Gadget(vm, this)
                try {
                    test(gadget)
                } finally {
                    gadget.end.cancel()
                    logged += gadget.link.logged
                }
            }
        }
    }

    private fun range(first: Int) = "bytes=$first-${first + RANGE - 1}"

    @Test
    fun `a file of any size comes whole, in ranges`() {
        val sizes = listOf(0, 1, RANGE - 1, RANGE, RANGE + 1, 2 * RANGE, 5_000_003)
        runs(sizes.associate { "$SECRET/$it" to local(content(it)) }) { gadget ->
            for (size in sizes) {
                val fetched = gadget.fetch("$SECRET/$size")
                assertEquals("ok $size", fetched.outcome)
                assertArrayEquals(content(size), fetched.bytes)
                assertEquals((0 until maxOf(size, 1) step RANGE).map(::range), fetched.ranges)
            }
        }
    }

    @Test
    fun `without a total the end is a 416`() {
        val sizes = mapOf(RANGE - 1 to 2, RANGE to 2, RANGE + 1 to 3, 2 * RANGE to 3)
        for ((size, requests) in sizes) {
            val noTotal = (0 until size step RANGE).map {
                mapOf("headers" to mapOf("Content-Range" to "bytes $it-${minOf(it + RANGE, size) - 1}/*"))
            }
            for (last in listOf(null, mapOf("headers" to mapOf("Content-Range" to null)))) {
                runs(mapOf(PATH to local(content(size))), noTotal + last) { gadget ->
                    val fetched = gadget.fetch(maxBytes = size.toLong())
                    assertEquals("ok $size", fetched.outcome)
                    assertArrayEquals(content(size), fetched.bytes)
                    assertEquals(requests, fetched.ranges.size)
                }
            }
        }
    }

    @Test
    fun `a range cut short without a total is not the end`() = runBlocking {
        val file = content(SIZE)
        val files = CallFiles({ _, headers ->
            val first = headers.single().value.substringAfter("=").substringBefore("-").toInt()
            val part = file.copyOfRange(first, minOf(first + RANGE / 2, SIZE))
            if (part.isEmpty()) LinkSession.Response(416, emptyList(), part)
            else LinkSession.Response(206, listOf(Header("Content-Range", "bytes $first-${first + part.size - 1}/*")), part)
        })
        val into = ByteArrayOutputStream()
        assertEquals("ok $SIZE", describe(files.fetch(PATH, into, SIZE.toLong())))
        assertArrayEquals(file, into.toByteArray())
    }

    @Test
    fun `a VM may ignore the range if the whole file fits one answer`() {
        val whole = mapOf("whole" to true)
        for ((size, outcome) in mapOf(
            0 to "ok 0", RANGE + 5 to "ok ${RANGE + 5}", 1024 * 1024 to "ok 1048576",
            1024 * 1024 + 1 to "BadAnswer: a response over 1048576 bytes",
        )) runs(mapOf(PATH to local(content(size))), listOf(whole)) { gadget ->
            val fetched = gadget.fetch()
            assertEquals(outcome, fetched.outcome)
            assertArrayEquals(if (outcome.startsWith("ok")) content(size) else ByteArray(0), fetched.bytes)
            assertEquals(1, fetched.ranges.size)
        }
    }

    /** The outcome, the bytes of the file written before it, and how the VM's answers differ from the right ones. */
    private class Bad(val outcome: String, val written: Int, vararg val answers: Map<String, Any?>?)

    private fun range(value: String?, vararg more: Pair<String, Any?>) =
        mapOf("headers" to mapOf("Content-Range" to value)) + more

    @Test
    fun `an answer that is not the range asked for ends the fetch`() {
        val last = RANGE - 1
        fun tagged(name: String, value: String) = mapOf("headers" to mapOf(name to value))
        val cases = listOf(
            Bad("refused", 0, mapOf("status" to 403)),
            Bad("refused", RANGE, null, mapOf("status" to 403)),
            Bad("NotFound: there is no such file", 0, mapOf("status" to 404)),
            Bad("BadAnswer: HTTP 500", RANGE, null, mapOf("status" to 500)),
            Bad("BadAnswer: HTTP 204", 0, mapOf("status" to 204, "size" to 0)),
            Bad("NoAnswer: the VM reset the request", RANGE, null, mapOf("reset" to true)),
            Bad("BadAnswer: the VM sent the whole file instead of a range", RANGE, null, mapOf("whole" to true, "size" to RANGE)),
            Bad(NO_RANGE, 0, range(null)),
            Bad(NO_RANGE, RANGE, null, range(null)),
            Bad(NO_RANGE, 0, range("bytes 0-$last")),
            Bad(NO_RANGE, 0, range("bytes 0-$last/$SIZE ")),
            Bad(NO_RANGE, 0, range("bytes 0-$last/٣")),
            Bad(NO_RANGE, 0, range("bytes 0-$last/9999999999999999999")),
            Bad(NO_RANGE, 0, range("bytes 0--1/0", "size" to 0)),
            Bad("BadAnswer: the VM sent another range", 0, range("bytes 1-$RANGE/$SIZE")),
            Bad("BadAnswer: the VM sent another range", RANGE, null, range("bytes 0-$last/$SIZE", "size" to RANGE)),
            Bad("BadAnswer: the VM sent Content-Range twice", 0, tagged("content-range", "bytes 0-$last/$SIZE")),
            Bad(LENGTH, 0, mapOf("size" to last)),
            Bad(LENGTH, 0, mapOf("size" to RANGE + 1)),
            Bad(LENGTH, 0, mapOf("size" to 0)),
            Bad(LENGTH, 0, range("bytes 0-$RANGE/$SIZE", "size" to RANGE + 1)),
            Bad(LENGTH, 0, range("bytes 0-$last/$last")),
            Bad(LENGTH, 0, range("bytes 0-0/$SIZE", "size" to 0)),
            Bad(LENGTH, 0, mapOf("whole" to true, "size" to 5, "headers" to mapOf("Content-Length" to "6"))),
            Bad(CHANGED, RANGE, null, range("bytes $RANGE-${2 * RANGE - 1}/${SIZE + 1}")),
            Bad(CHANGED, RANGE, null, mapOf("replace" to local(content(SIZE + 1)))),
            Bad(CHANGED, RANGE, null, mapOf("replace" to local(content(RANGE)))),
            Bad(CHANGED, RANGE, null, mapOf("replace" to local(content(5)))),
            Bad(CHANGED, RANGE, null, range(null, "status" to 416, "size" to 0)),
            Bad(CHANGED, 0, range("bytes */5", "status" to 416, "size" to 0)),
            Bad(NO_RANGE, 0, range("bytes */?", "status" to 416, "size" to 0)),
            Bad(NO_RANGE, 0, range(null, "status" to 416, "size" to 0)),
            Bad(CHANGED, RANGE, tagged("ETag", "\"1\""), tagged("etag", "\"2\"")),
            Bad(CHANGED, RANGE, tagged("last-modified", "Mon"), tagged("Last-Modified", "Tue")),
            Bad("ok $SIZE", SIZE, tagged("ETag", "\"1\""), tagged("etag", "\"1\""), tagged("ETag", "\"1\"")),
            // A range cut short is still good when it says so: the next one starts where it ended.
            Bad("ok $SIZE", SIZE, range("bytes 0-9/$SIZE", "size" to 10)),
        )
        val file = local(content(SIZE))
        // Each case has its own path, for "replace" keeps the other file.
        val files = cases.indices.associate { "$SECRET/$it" to file }
        for ((index, case) in cases.withIndex()) runs(files, case.answers.toList()) { gadget ->
            val fetched = gadget.fetch("$SECRET/$index")
            assertEquals("case $index", case.outcome, fetched.outcome)
            assertArrayEquals("case $index", content(SIZE).copyOf(case.written), fetched.bytes)
            // The session is still good.
            assertEquals("ok $SIZE", gadget.fetch("$SECRET/${(index + 1) % cases.size}").outcome)
        }
    }

    @Test
    fun `no more than maxBytes is written, and a total over it stops at once`() {
        val size = RANGE + 10
        val noTotal = listOf(range("bytes 0-${RANGE - 1}/*"), range("bytes $RANGE-${size - 1}/*"))
        val answers = listOf(null, null, null) + noTotal + listOf(mapOf("whole" to true), null)
        runs(mapOf(PATH to local(content(size)), "empty" to local(ByteArray(0))), answers) { gadget ->
            assertEquals("ok $size", gadget.fetch(maxBytes = size.toLong()).outcome)
            for ((written, requests) in listOf(0 to 1, RANGE to 2, 0 to 1)) {
                val fetched = gadget.fetch(maxBytes = size - 1L)
                assertEquals("TooLarge: the file is over 524.2 KB", fetched.outcome)
                assertEquals(listOf(written, requests), listOf(fetched.bytes.size, fetched.ranges.size))
            }
            assertEquals("ok 0", gadget.fetch("empty", maxBytes = 0).outcome)
            val negative = gadget.start { files ->
                assertThrows(IllegalArgumentException::class.java) {
                    runBlocking { files.fetch(PATH, ByteArrayOutputStream(), -1) }
                }
            }
            negative.await()
        }
    }

    @Test
    fun `every path names one file under the root, and the same one as in Python`() {
        val names = listOf(
            "a b+c", "caf\u00e9/\ud83d\udca1.png", "100%", "%2e%2e/x", "%2F", "a?b=c&d", "a#b", "a\\..\\b", "..a/b..", ".../x",
            "a//b", "./a", "a/.", "sandbox://x", "http://127.0.0.1/x", "-._~!*'()[]@:;,=\$\"<>|^`{}", "a\r\nHost: b\u0000\u007f",
            "x".repeat(4096), "\u00e9".repeat(2048),
        )
        runs(names.associateWith { local(it.toByteArray()) }) { gadget ->
            for (name in names) for (path in listOf(name, "/$name", "//$name")) {
                if (path.length > 4097) continue
                val fetched = gadget.fetch(path)
                assertEquals(name, String(fetched.bytes))
                assertTrue(fetched.paths.all { Regex("/fs/raw/[A-Za-z0-9%._~/-]+").matches(it as String) })
            }
            val refused = mapOf(
                "the path has a .. part" to listOf("..", "../api/gadget/me", "a/../../../chat/history", "/../x", "a/..", "//.."),
                "the path is empty" to listOf("", "/", "//"),
                "the path is too long" to listOf("x".repeat(4097), "\u00e9".repeat(2049), "x".repeat(3_000_000)),
                "the path is not valid text" to listOf("a\ud83d", "\udca1b"),
            )
            for ((reason, paths) in refused) for (path in paths) {
                val fetched = gadget.fetch(path)
                assertEquals("BadPath: $reason", fetched.outcome)
                assertEquals(emptyList<Any?>(), fetched.paths)
            }
            assertEquals("NotFound: there is no such file", gadget.fetch("$SECRET/none").outcome)
        }
    }

    @Test
    fun `a File is replaced only by a whole one`() {
        val size = 2 * RANGE
        val target = File(folder.newFolder("target"), "picture").apply { writeText("old") }
        fun only(expected: ByteArray) {
            assertEquals(listOf("picture"), target.parentFile.list()!!.toList())
            assertArrayEquals(expected, target.readBytes())
        }
        val old = "old".toByteArray()
        val answers = listOf(null, mapOf("status" to 500), null, mapOf("hold" to true))
        runs(mapOf(PATH to local(content(size))), answers) { gadget ->
            assertEquals("BadAnswer: HTTP 500", describe(gadget.start { it.fetch(PATH, target, MAX) }.await()))
            only(old)
            gadget.vm.until("message")

            val stopped = gadget.start(timeoutMillis = 1000) { it.fetch(PATH, target, MAX) }
            assertTrue(runCatching { stopped.await() }.isFailure)
            only(old)

            assertEquals("ok $size", describe(gadget.start { it.fetch(PATH, target, MAX) }.await()))
            only(content(size))

            val nowhere = gadget.start { it.fetch(PATH, File(target.parentFile, "none/$SECRET"), MAX) }
            assertEquals("NotSaved: the device could not save the file", describe(nowhere.await()))
            assertTrue("a fetched file was not saved: FileNotFoundException" in gadget.link.logged)
            assertEquals("ok $size", describe(gadget.start { it.fetch(PATH, ByteArrayOutputStream(), MAX) }.await()))
        }
    }

    private val five = LinkSession.Response(200, emptyList(), ByteArray(5))

    @Test
    fun `a full disk is told, and leaves the old File`() = runBlocking {
        val target = File(folder.newFolder(), "x").apply { writeText("old") }
        val full = CallFiles({ _, _ -> five }, sync = { throw IOException("$SECRET: no space left") })
        assertEquals("NotSaved: the device could not save the file", describe(full.fetch(PATH, target, MAX)))
        assertEquals("old", target.readText())
        assertEquals(listOf("x"), target.parentFile.list()!!.toList())
    }

    @Test
    fun `a size is told as a person says it, and never as more than it is`() {
        val sizes = mapOf(
            0L to "0 bytes", 1L to "1 byte", 999L to "999 bytes", 1000L to "1 KB", 1024L to "1 KB", 1099L to "1 KB",
            8_000_000L to "8 MB", 8L * 1024 * 1024 to "8 MB", 1_500_000L to "1.5 MB", 7_999_999L to "7.9 MB",
            100L * 1024 * 1024 to "100 MB", 1_024_000_000L to "1 GB", 2_500_000_000L to "2.5 GB",
            Long.MAX_VALUE to "9223372036.8 GB",
        )
        for ((bytes, words) in sizes) assertEquals(words, inWords(bytes))
    }

    @Test
    fun `a File is replaced in one step, by the file that was written`() = runBlocking {
        fun key(file: File) = checkNotNull(Files.readAttributes(file.toPath(), BasicFileAttributes::class.java).fileKey())
        val target = File(folder.newFolder(), "x").apply { writeText("old") }
        lateinit var written: Any
        val files = CallFiles({ _, _ ->
            written = key(target.parentFile.listFiles()!!.single { it != target })
            five
        })
        assertEquals("ok 5", describe(files.fetch(PATH, target, MAX)))
        assertEquals(written, key(target))
    }

    @Test
    fun `a File is not replaced once the caller is cancelled`() = runBlocking {
        val target = File(folder.newFolder(), "x").apply { writeText("old") }
        lateinit var caller: Job
        // After the last byte is written.
        val files = CallFiles({ _, _ -> five }, sync = { caller.cancel() })
        caller = launch(start = CoroutineStart.LAZY) { files.fetch(PATH, target, MAX) }
        caller.join()
        assertTrue(caller.isCancelled)
        assertEquals("old", target.readText())
        assertEquals(listOf("x"), target.parentFile.list()!!.toList())
    }

    @Test
    fun `a cancelled caller gets no result`() = runBlocking {
        var result: Any? = null
        val files = CallFiles({ _, _ -> awaitCancellation() })
        val caller = launch(start = CoroutineStart.UNDISPATCHED) {
            result = runCatching { files.fetch(PATH, ByteArrayOutputStream(), MAX) }.exceptionOrNull()
        }
        yield()
        caller.cancelAndJoin()
        assertTrue("$result", result is CancellationException)
    }

    @Test
    fun `parts that an ended process left are removed, and nothing else`() = runBlocking {
        val stale = "musegadget-01234567-89ab-cdef-0123-456789abcdef.part"
        val others = setOf("fetch1.part", "musegadget-1.part", "musegadget-picture.part", "$stale.txt", "my $stale", "x")
        val here = folder.newFolder()
        val elsewhere = File(folder.newFolder(), stale).apply { writeText("s") }
        for (name in others + stale) File(here, name).writeText("s")
        val inner = CallFiles({ _, _ -> five })
        val outer = CallFiles({ _, _ ->
            assertEquals(others.size + 1, here.list()!!.size)
            // This one starts while the part of the other is there.
            assertEquals("ok 5", describe(inner.fetch(PATH, File(here, "y"), MAX)))
            five
        })
        assertEquals("ok 5", describe(outer.fetch(PATH, File(here, "x"), MAX)))
        assertEquals(others + "y", here.list()!!.toSet())
        assertTrue(elsewhere.exists())
    }

    /** What stops a command stops its fetch: the VM is told, if it is still there, and no other range is asked for. */
    @Test
    fun `a fetch ends with its command, its session and its pairing`() {
        val ways = mapOf<String, suspend (Gadget) -> Unit>(
            "timeout" to {},
            "close" to { it.vm.tell("close") },
            "stop" to { it.end.cancel() },
            "pairing" to { it.link.pairing.value = "pairing-2" },
        )
        for ((way, stop) in ways) {
            runs(mapOf(PATH to local(content(SIZE))), listOf(null, mapOf("hold" to true))) { gadget ->
                val into = ByteArrayOutputStream()
                val fetch = gadget.start(if (way == "timeout") 1000 else 60_000) { it.fetch(PATH, into, MAX) }
                repeat(2) { gadget.vm.next("file") }
                stop(gadget)
                val result = withTimeout(10_000) { runCatching { fetch.await() } }
                if (way == "timeout") {
                    assertTrue("$result", result.exceptionOrNull() is CancellationException)
                    val after = listOf(gadget.vm.until("message"), gadget.vm.until("reset")).flatten()
                    assertTrue(after.none { it["event"] == "file" })
                } else {
                    assertEquals("NoAnswer: the session is over", describe(result.getOrThrow()))
                    assertTrue(gadget.vm.rest().none { it["event"] == "file" })
                }
                assertEquals(RANGE, into.size())
            }
        }
    }

    @Test
    fun `a fetch cannot outlive its command`() {
        val hold = mapOf("hold" to true)
        runs(mapOf(PATH to local(content(SIZE))), listOf(hold, hold)) { gadget ->
            // The handler returns with a fetch under way elsewhere, or passes its timeout and goes on.
            for (timeout in listOf(60_000L, 1000L)) {
                lateinit var kept: CallFiles
                lateinit var elsewhere: Deferred<FetchResult>
                val target = File(folder.newFolder(), "x")
                val handler = gadget.start(timeout) {
                    kept = it
                    elsewhere = async(Dispatchers.IO) { it.fetch(PATH, target, MAX) }
                    if (timeout == 1000L) withContext(NonCancellable) { elsewhere.join() }
                    gadget.vm.next("file")
                }
                runCatching { handler.await() }
                assertEquals("CommandOver: the command is over", describe(withTimeout(10_000) { elsewhere.await() }))
                assertEquals(emptyList<String>(), target.parentFile.list()!!.toList())
                assertEquals("CommandOver: the command is over", describe(kept.fetch(PATH, ByteArrayOutputStream(), MAX)))
            }
            // The two that were held, one of which was read above.
            assertEquals(1, gadget.vm.rest().count { it["event"] == "file" })
        }
    }

    @Test
    fun `an answer that comes as the command ends is not written`() = runBlocking {
        lateinit var files: CallFiles
        files = CallFiles({ _, _ ->
            files.close()
            withContext(NonCancellable) { delay(50) }
            LinkSession.Response(200, emptyList(), ByteArray(5))
        })
        val into = ByteArrayOutputStream()
        assertEquals("CommandOver: the command is over", describe(files.fetch(PATH, into, MAX)))
        assertEquals(0, into.size())
    }

    @Test
    fun `fetches at the same time do not mix`() {
        val sizes = List(4) { 3 * RANGE + it }
        runs(sizes.associate { "$SECRET/$it" to local(content(it)) }) { gadget ->
            val together = CompletableDeferred<Unit>()
            val waiting = AtomicInteger()
            suspend fun fetch(files: CallFiles, size: Int): Pair<Int, ByteArray> {
                val into = ByteArrayOutputStream()
                // Both have their first range before either asks for its second.
                val held = object : OutputStream() {
                    override fun write(byte: Int) = into.write(byte)

                    override fun write(bytes: ByteArray, offset: Int, length: Int) {
                        into.write(bytes, offset, length)
                        if (waiting.incrementAndGet() == sizes.size) together.complete(Unit)
                        runBlocking { together.await() }
                    }
                }
                assertEquals("ok $size", describe(files.fetch("$SECRET/$size", held, MAX)))
                return size to into.toByteArray()
            }
            // Two commands with two each.
            val commands = sizes.chunked(2).map { pair ->
                gadget.start { files ->
                    coroutineScope { pair.map { async(Dispatchers.IO) { fetch(files, it) } }.awaitAll() }
                }
            }
            for ((size, bytes) in commands.awaitAll().flatten()) assertArrayEquals(content(size), bytes)
        }
    }

    @Test
    fun `what the stream throws reaches the handler, and Muse hears nothing of it`() =
        runs(mapOf(PATH to local(content(SIZE)))) { gadget ->
            val full = object : OutputStream() {
                override fun write(byte: Int) = throw IOException("$SECRET is full")
            }
            val thrown = runCatching { gadget.start { it.fetch(PATH, full, MAX) }.await() }.exceptionOrNull()
            assertTrue("$thrown", thrown is IOException)
            val events = gadget.vm.until("message")
            assertEquals(1, events.count { it["event"] == "file" })
            @Suppress("UNCHECKED_CAST")
            assertEquals("command failed", (events.last()["message"] as Map<String, Any?>)["error"])
        }

    private companion object {
        const val RANGE = 512 * 1024
        const val SIZE = 2 * RANGE + 100
        const val MAX = 10_000_000L
        const val SECRET = "file-secret"
        const val PATH = "$SECRET/a picture.png"
        const val NO_RANGE = "BadAnswer: the VM's answer does not say its range"
        const val LENGTH = "BadAnswer: the VM's answer has a wrong length"
        const val CHANGED = "Changed: the file changed during the fetch"

        fun describe(result: FetchResult) = when (result) {
            is FetchResult.Ok -> "ok ${result.bytes}"
            FetchResult.Refused -> "refused"
            is FetchResult.Failed -> "${result.kind}: ${result.reason}"
        }
    }
}
