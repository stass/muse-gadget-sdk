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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CommandTest {
    /** With half a surrogate pair, which JSON cannot carry. */
    private val half = "a\uD83D"

    private fun refuses(action: () -> Unit) {
        assertThrows(IllegalArgumentException::class.java) { action() }
    }

    private fun command(
        name: String = "a.b", description: String = "x", required: Map<String, Param> = emptyMap(),
        optional: Map<String, Param> = emptyMap(), timeout: Duration = 1.seconds,
        handler: CommandHandler = { CommandResult.ok() },
    ) = Command(name, description, required, optional, timeout, handler)

    private val noVm: VmGet = { _, _ -> error("no VM") }

    private suspend fun CommandRunner.run(name: String, timeoutMillis: Long? = null, mayStart: () -> Boolean = { true }) =
        answer(name, emptyMap(), timeoutMillis, mayStart)

    private suspend fun CommandRunner.answer(
        name: String, params: Map<String, Any?>, timeoutMillis: Long? = null, mayStart: () -> Boolean = { true },
    ): Map<String, Any?>? {
        var answer: Map<String, Any?>? = null
        run(name, take(name, params), timeoutMillis, mayStart, noVm, { it.message(1) }) { answer = it }
        return answer
    }

    @Test
    fun `a declaration outside the rules is refused`() {
        val param = Param.string("x")
        for (name in listOf("lamp.set", "a.b.c", "a1_.b2_", "a." + "b".repeat(62))) command(name)
        for (name in listOf(
            "lamp", "Lamp.set", "lamp.", ".set", "lamp..set", "1a.b", "a-b.c", "a.b\n", "a." + "b".repeat(63),
            "system.run", "file.read", "device.guide", "link.x",
        )) refuses { command(name) }
        command(timeout = 600.seconds)
        for (timeout in listOf(Duration.ZERO, 999.microseconds, 600_001.milliseconds, Duration.INFINITE)) {
            refuses { command(timeout = timeout) }
        }
        refuses { command(description = " ") }
        refuses { command(description = half) }
        refuses { command(required = mapOf(half to param)) }
        refuses { command(optional = mapOf(half to param)) }
        refuses { Param.string(half) }
        refuses { command(required = mapOf("p" to param), optional = mapOf("p" to param)) }
        refuses { CommandRunner(listOf(command(), command())) }
        refuses { CommandRunner(listOf(command())).declare(command()) }
    }

    @Test
    fun `a config outside the rules is refused`() {
        fun config(
            modelId: String = "acme-lamp", modelName: String = "Acme", displayName: String = "Lamp", version: String = "1",
            dataNotice: String = "None.", guide: String? = null,
        ) = GadgetConfig(modelId, modelName, displayName, version, dataNotice, guide)
        config(modelId = "a".repeat(64), modelName = " !#[]~".repeat(21), guide = "é".repeat(2048))
        for (id in listOf("", "Acme", "a_b", "a".repeat(65), "a\n", "muse-lamp", "esp-link-2")) {
            refuses { config(modelId = id) }
        }
        for (name in listOf("", "a\"b", "a\\b", "é", "a\n", "a".repeat(129))) refuses { config(modelName = name) }
        for (guide in listOf("", "é".repeat(2048) + "a")) refuses { config(guide = guide) }
        refuses { config(dataNotice = " ") }
        refuses { config(displayName = "") }
        refuses { config(version = "") }
        refuses { config(displayName = half) }
        refuses { config(version = half) }
        refuses { config(dataNotice = half) }
        refuses { config(guide = half) }
    }

    @Test
    fun `each type takes its values and no others`() {
        val values = listOf("s", 1L, BigInteger.TEN.pow(30), 1.0, true, emptyMap<String, Any?>(), emptyList<Any?>(), null)
        val takes = mapOf(
            Param.string("") to listOf(0), Param.integer("") to listOf(1, 2), Param.number("") to listOf(1, 2, 3),
            Param.boolean("") to listOf(4), Param.`object`("") to listOf(5), Param.array("") to listOf(6),
        )
        for ((param, taken) in takes) {
            val command = command(optional = mapOf("p" to param))
            assertEquals(taken, values.indices.filter { command.problem(mapOf("p" to values[it])) == null })
        }
    }

    @Test
    fun `a whole number too large for a double is no number`() {
        val huge = mapOf("p" to BigInteger.TEN.pow(400))
        assertEquals("p must be a number", command(optional = mapOf("p" to Param.number(""))).problem(huge))
        val integer = command(optional = mapOf("p" to Param.integer("")))
        assertNull(integer.problem(huge))
        refuses { integer.call(integer.take(huge), CallFiles(noVm)).double("p") }
    }

    @Test
    fun `a call has only what is declared, as what it is`() {
        val int = Param.integer("")
        val command = command(required = mapOf("i" to int, "big" to int, "huge" to int), optional = mapOf("absent" to int))
        val params = mapOf("i" to 5L, "big" to (1L shl 40), "huge" to BigInteger.TEN.pow(30), "stray" to "x")
        val call = command.call(command.take(params), CallFiles(noVm))
        assertEquals(listOf(5, 5L, 5.0), listOf(call.int("i"), call.long("i"), call.double("i")))
        assertEquals(1L shl 40, call.long("big"))
        assertEquals(1e30, call.double("huge"), 0.0)
        assertNull(call.intOrNull("absent"))
        assertNull(call.stringOrNull("stray"))
        refuses { call.int("absent") }
        refuses { call.int("big") }
        refuses { call.long("huge") }
        refuses { call.string("i") }
    }

    @Test
    fun `null is as good as nothing`() = runBlocking {
        val int = Param.integer("")
        lateinit var seen: CommandCall
        val command = command(required = mapOf("need" to int), optional = mapOf("may" to int, "list" to Param.array(""))) {
            seen = it
            CommandResult.ok()
        }
        val runner = CommandRunner(listOf(command))
        assertEquals("need is required", runner.answer("a.b", mapOf("need" to null))!!["error"])
        val given = mapOf("need" to 1L, "may" to null, "list" to listOf(null), "stray" to null)
        assertEquals(true, runner.answer("a.b", given)!!["ok"])
        assertNull(seen.intOrNull("may"))
        assertEquals("may is required", assertThrows(IllegalArgumentException::class.java) { seen.int("may") }.message)
        assertEquals("only a whole parameter", listOf(null), seen.list("list"))
        assertEquals(emptySet<String>(), seen.unknown)
    }

    @Test
    fun `the handler and the log are told the names of unknown parameters, and never the values`() = runBlocking {
        val logged = ArrayList<String>()
        lateinit var seen: CommandCall
        val command = command(optional = mapOf("color" to Param.string(""))) {
            seen = it
            CommandResult.ok(mapOf("ignored" to it.unknown.toList()))
        }
        val runner = CommandRunner(listOf(command), log = logged::add)
        val answer = runner.answer("a.b", mapOf("colour" to "secret", "color" to "red", "x\ny" to listOf("secret")))
        assertEquals(mapOf("ignored" to listOf("colour", "x\ny")), answer!!["payload"])
        assertEquals("red", seen.string("color"))
        assertNull(seen.stringOrNull("colour"))
        assertEquals("a.b has unknown parameters: colour, x?y", logged.first())
        assertTrue(logged.none { "secret" in it })

        logged.clear()
        assertEquals(true, runner.answer("a.b", mapOf("color" to "red"))!!["ok"])
        assertEquals(emptySet<String>(), seen.unknown)
        assertTrue(logged.none { "unknown" in it })

        // The misspelt one may be why the command is refused.
        logged.clear()
        val strict = CommandRunner(listOf(command(required = mapOf("color" to Param.string("")))), log = logged::add)
        assertEquals("color is required", strict.answer("a.b", mapOf("colour" to "red"))!!["error"])
        assertEquals(listOf("a.b has unknown parameters: colour", "a.b refused"), logged)

        // However many and long they are, and also if the cut goes through a character.
        assertEquals(true, runner.answer("a.b", List(1000) { "$it" + "x".repeat(61) + "\ud83d\udca1" to 1L }.toMap())!!["ok"])
        assertEquals(16, seen.unknown.size)
        assertTrue(seen.unknown.all { it.length <= 64 && Json.isWritable(it) })
    }

    @Test
    fun `Muse is told which parameter a getter could not give`() = runBlocking {
        val number = Param.number("")
        fun told(params: Map<String, Any?>, read: (CommandCall) -> Any?): String? {
            val command = command(optional = mapOf("p" to number)) { read(it); CommandResult.ok() }
            return runBlocking { CommandRunner(listOf(command)).answer("a.b", params) }?.get("error") as String?
        }
        val big = mapOf("p" to (1L shl 40))
        val huge = mapOf("p" to BigInteger.TEN.pow(30))
        assertEquals("p is out of range", told(big) { it.intOrNull("p") })
        assertEquals("p is out of range", told(big) { it.int("p") })
        val small = mapOf("p" to Int.MIN_VALUE - 1L)
        assertEquals("p is out of range", told(small) { it.int("p") })
        for (edge in listOf(Int.MIN_VALUE, Int.MAX_VALUE)) {
            assertEquals(null, told(mapOf("p" to edge.toLong())) { check(it.int("p") == edge) })
        }
        assertEquals("p is out of range", told(huge) { it.longOrNull("p") })
        assertEquals("p must be a whole number", told(mapOf("p" to 1.5)) { it.int("p") })
        assertEquals("p is required", told(emptyMap()) { it.double("p") })
        assertEquals(null, told(emptyMap()) { it.intOrNull("p") })
        assertEquals("another exception is not told", "command failed", told(big) { require(false) { "synthetic" } })
    }

    @Test
    fun `a CommandException tells Muse its message, and any other exception nothing`() = runBlocking {
        class Own(val code: Int) : CommandException("the lamp is $code degrees hot")
        fun told(handler: CommandHandler) =
            runBlocking { CommandRunner(listOf(command(handler = handler))).answer("a.b", emptyMap()) }?.get("error")
        assertEquals("the lamp is hot", told { throw CommandException("the lamp is hot", IllegalStateException("secret")) })
        assertEquals("the lamp is 90 degrees hot", told { throw Own(90) })
        assertEquals("the lamp is hot", told { withContext(Dispatchers.Default) { throw CommandException("the lamp is hot") } })
        assertEquals("command failed", told { throw IllegalStateException("secret", CommandException("secret")) })
    }

    @Test
    fun `a command waiting for a slot asks again before it starts`() = runBlocking {
        for (paired in listOf(true, false)) {
            var current = true
            val gate = CompletableDeferred<Unit>()
            var ran = 0
            val wait = command("a.wait") { gate.await(); CommandResult.ok() }
            val runner = CommandRunner(listOf(wait, command("a.b") { ran++; CommandResult.ok() }))
            val busy = List(CommandRunner.SLOTS) { async(start = CoroutineStart.UNDISPATCHED) { runner.run("a.wait") } }
            val queued = async(start = CoroutineStart.UNDISPATCHED) { runner.run("a.b") { current } }
            assertEquals(0, ran)
            current = paired
            gate.complete(Unit)
            busy.forEach { it.await() }
            assertEquals(paired, queued.await() != null)
            assertEquals(if (paired) 1 else 0, ran)
        }
    }

    @Test
    fun `a handler that cannot be stopped answers in time but keeps its slot`() = runBlocking {
        val release = CountDownLatch(1)
        val runner = CommandRunner(listOf(command("a.stuck") { release.await(); CommandResult.ok() }, command("a.b")))
        try {
            repeat(CommandRunner.SLOTS) {
                val result = withTimeout(20_000) { runner.run("a.stuck", timeoutMillis = 20) }
                assertEquals("timeout", result!!["error"])
            }
            val next = async(Dispatchers.Default) { runner.run("a.b") }
            Thread.sleep(100)
            assertFalse(next.isCompleted)
            release.countDown()
            assertTrue(withTimeout(20_000) { next.await() }!!["ok"] as Boolean)
        } finally {
            release.countDown()
        }
    }

    private fun CoroutineScope.start(action: suspend () -> Map<String, Any?>?) =
        async(start = CoroutineStart.UNDISPATCHED) { action() }

    @Test
    fun `behind handlers that cannot be stopped, some wait until their time is over and the rest are told busy`() =
        runBlocking {
            val release = CountDownLatch(1)
            val ran = AtomicInteger()
            val b = command("a.b") { ran.incrementAndGet(); CommandResult.ok() }
            val runner = CommandRunner(listOf(command("a.stuck") { release.await(); CommandResult.ok() }, b))
            try {
                val stuck = List(CommandRunner.SLOTS) { start { runner.run("a.stuck") } }
                val waiting = List(CommandRunner.MAX_WAITING) { start { runner.run("a.b", timeoutMillis = 50) } }
                assertFalse(waiting.any { it.isCompleted })
                val over = start { runner.run("a.b") }
                assertTrue(over.isCompleted)
                assertEquals("busy", over.await()!!["error"])
                for (one in waiting) assertEquals("timeout", withTimeout(20_000) { one.await() }!!["error"])
                // Those that gave up made room, and so does a cancelled one.
                repeat(CommandRunner.MAX_WAITING + 1) { start { runner.run("a.b") }.cancelAndJoin() }
                val last = start { runner.run("a.b", timeoutMillis = 20_000) }
                release.countDown()
                assertEquals(true, withTimeout(20_000) { last.await() }!!["ok"])
                assertEquals(1, ran.get())
                stuck.forEach { it.cancel() }
            } finally {
                release.countDown()
            }
        }

    @Test
    fun `what waits is checked first, keeps only what is declared, and is limited in memory`() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val text = command("a.text", required = mapOf("p" to Param.array("")), timeout = 60.seconds) {
            gate.await()
            CommandResult.ok()
        }
        val runner = CommandRunner(listOf(text))
        fun start(params: Map<String, Any?>) = start { runner.answer("a.text", params) }
        // Over the limit together, though not each.
        val large = List(3) { "x".repeat(CommandRunner.MAX_WAITING_BYTES.toInt() / 10) }
        val busy = List(CommandRunner.SLOTS) { start(mapOf("p" to large)) }
        assertEquals("p is required", start(emptyMap()).await()!!["error"])
        assertEquals("unknown command", start { runner.run("a.c") }.await()!!["error"])
        val waiting = listOf(start(mapOf("p" to large)), start(mapOf("p" to emptyList<Any?>(), "stray" to large)))
        assertFalse(waiting.any { it.isCompleted })
        val over = start(mapOf("p" to large))
        assertTrue(over.isCompleted)
        assertEquals("busy", over.await()!!["error"])
        assertEquals(setOf("p"), runner.take("a.text", mapOf("p" to 1L, "stray" to large)).declared.keys)
        gate.complete(Unit)
        for (one in busy + waiting) assertEquals(true, withTimeout(20_000) { one.await() }!!["ok"])
    }

    @Test
    fun `parameters of any size may wait alone, and make room when they go`() = runBlocking {
        var gate = CompletableDeferred<Unit>()
        val text = command("a.text", optional = mapOf("p" to Param.string("")), timeout = 60.seconds) {
            gate.await()
            CommandResult.ok()
        }
        val runner = CommandRunner(listOf(text))
        fun start(params: Map<String, Any?>) = start { runner.answer("a.text", params) }
        val huge = mapOf("p" to "x".repeat(CommandRunner.MAX_WAITING_BYTES.toInt()))
        val half = mapOf("p" to "x".repeat(CommandRunner.MAX_WAITING_BYTES.toInt() / 4))
        // In the second round a small one waits already, so only the room the first one gave back lets the next in.
        for (waits in listOf(listOf(huge), listOf(emptyMap(), half))) {
            gate = CompletableDeferred()
            val running = List(CommandRunner.SLOTS) { start(emptyMap()) }
            val waiting = waits.map(::start)
            assertFalse(waiting.any { it.isCompleted })
            assertEquals("busy", start(huge).await()!!["error"])
            gate.complete(Unit)
            for (one in running + waiting) assertEquals(true, withTimeout(20_000) { one.await() }!!["ok"])
        }
    }

    @Test
    fun `small commands may wait however much the large ones take, and are limited in number`() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val text = command("a.text", optional = mapOf("p" to Param.string("")), timeout = 60.seconds) {
            gate.await()
            CommandResult.ok()
        }
        val runner = CommandRunner(listOf(text))
        fun start(chars: Long) = start { runner.answer("a.text", mapOf("p" to "x".repeat(chars.toInt()))) }
        val small = CommandRunner.SMALL_BYTES / 2 - 200
        val running = List(CommandRunner.SLOTS) { start(0) }
        // As many as get in of the least that are large, and as much as one may take besides.
        val large = generateSequence { start(CommandRunner.SMALL_BYTES / 2) }.takeWhile { !it.isCompleted }.toList()
        assertTrue("${large.size}", large.size in 100..CommandRunner.MAX_WAITING / 2)
        val waiting = List(CommandRunner.MAX_WAITING - large.size) { start(small) }
        assertFalse((large + waiting).any { it.isCompleted })
        assertEquals("busy", start(small).await()!!["error"])
        gate.complete(Unit)
        for (one in running + large + waiting) assertEquals(true, withTimeout(20_000) { one.await() }!!["ok"])

        // One that takes it all.
        val held = CompletableDeferred<Unit>()
        val other = CommandRunner(listOf(command("a.text", optional = mapOf("p" to Param.string("")), timeout = 60.seconds) {
            held.await()
            CommandResult.ok()
        }))
        fun next(chars: Int) = start { other.answer("a.text", mapOf("p" to "x".repeat(chars))) }
        val all = List(CommandRunner.SLOTS) { next(0) } + next(520_000) + List(20) { next(100) }
        assertFalse(all.any { it.isCompleted })
        held.complete(Unit)
        for (one in all) assertEquals(true, withTimeout(20_000) { one.await() }!!["ok"])
    }

    @Test
    fun `a result keeps its slot until it is sent`() = runBlocking<Unit> {
        val ran = AtomicInteger()
        val runner = CommandRunner(listOf(command("a.b", timeout = 60.seconds) { ran.incrementAndGet(); CommandResult.ok() }))
        val gate = CompletableDeferred<Unit>()
        val sending = List(CommandRunner.SLOTS) { CompletableDeferred<Unit>() }
        val first = sending.map {
            async(start = CoroutineStart.UNDISPATCHED) {
                runner.run("a.b", runner.take("a.b", emptyMap()), null, { true }, noVm, { result -> result }) { _ ->
                    it.complete(Unit)
                    gate.await()
                }
            }
        }
        withTimeout(20_000) { sending.forEach { it.await() } }
        assertEquals("timeout", withTimeout(20_000) { runner.run("a.b", timeoutMillis = 50) }!!["error"])
        assertEquals(CommandRunner.SLOTS, ran.get())
        // One that is cancelled while it sends gives its slot back.
        first[0].cancelAndJoin()
        assertEquals(true, withTimeout(20_000) { runner.run("a.b") }!!["ok"])
        gate.complete(Unit)
    }

    @Test
    fun `a slot that comes when the time is over runs nothing`() = runBlocking {
        val pool = HeldDispatcher()
        var ran = false
        val runner = CommandRunner(listOf(command("a.b") { ran = true; CommandResult.ok() }), pool)
        val late = start { runner.run("a.b", timeoutMillis = 1) }
        Thread.sleep(5)
        pool.release()
        assertEquals("timeout", withTimeout(20_000) { late.await() }!!["error"])
        assertFalse(ran)
    }

    @Test
    fun `a handler past its time is cancelled, and the invoke cannot raise that time`() = runBlocking {
        val runner = CommandRunner(
            listOf(command("a.wait", timeout = 20.milliseconds) { awaitCancellation() }, command("a.b", timeout = 60.seconds)),
        )
        withTimeout(20_000) {
            repeat(CommandRunner.SLOTS) {
                assertEquals("timeout", runner.run("a.wait", timeoutMillis = 60_000)!!["error"])
            }
            assertEquals(true, runner.run("a.b")!!["ok"])
        }
    }

    @Test
    fun `a registration over the limit is refused`() {
        fun size(description: Int) = LinkRegistration(
            LinkHarness.CONFIG, "gadget-000001", CommandRunner(listOf(command(description = "x".repeat(description)))),
        ).encode("id").size
        val room = ControlStream.MAX_OUTBOUND_BYTES - size(1) + 1
        assertEquals(ControlStream.MAX_OUTBOUND_BYTES, size(room))
        refuses { size(room + 1) }
    }
}
