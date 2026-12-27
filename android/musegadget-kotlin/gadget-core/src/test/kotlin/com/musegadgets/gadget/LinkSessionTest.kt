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

import java.io.IOException
import java.math.BigInteger
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** The link over OkHttp against tools/vm.py, a VM made from the Linux client's own code. */
@OptIn(ExperimentalCoroutinesApi::class)
class LinkSessionTest {
    private val harnesses = mutableListOf<LinkHarness>()

    @Before
    fun `Python has what the VM needs`() = PythonTool.requirePackages("cryptography", "websockets")

    @After
    fun `nothing secret was logged`() =
        assertEquals(emptyList<String>(), LinkHarness.leaks(harnesses.flatMap { it.logged }))

    private fun link(
        vm: PythonVm,
        commands: List<Command> = listOf(LinkHarness.lamp()),
        unheard: Boolean = false,
        pool: CoroutineDispatcher = Dispatchers.IO,
        wrap: (LinkSocket) -> LinkSocket = { it },
    ) = LinkHarness(vm, commands, unheard, pool, wrap).also { harnesses += it }

    private fun runs(
        vararg options: Pair<String, Any?>,
        test: suspend CoroutineScope.(PythonVm) -> Unit,
    ) = PythonVm(*options).use { vm -> runBlocking { withTimeout(60_000) { test(vm) } } }

    private suspend fun assertEnds(expected: LinkEnd, session: Deferred<LinkEnd>) = assertEquals(expected, session.await())

    @Test
    fun `it registers, runs a command, gives the guide and ends when Muse removes it`() = runs { vm ->
        val link = link(vm)
        val end = link.start(this)
        val upgrade = vm.next("upgrade")
        assertEquals("/v1/noise?vm_id=vm%201%26x%27%C3%A9%2F${LinkHarness.VM_SECRET}", upgrade["path"])
        assertEquals("Bearer ${LinkHarness.BEARER}", upgrade["authorization"])
        assertEquals("agent/1", upgrade["user_agent"])
        assertNull(upgrade["extensions"])
        vm.next("handshake")
        val control = vm.next("request")
        assertEquals(listOf(6L, "POST", "/api/gadget/control"), listOf(control["service"], control["verb"], control["path"]))
        assertEquals(true, vm.next("register")["as_expected"])
        val me = vm.next("request")
        assertEquals(listOf(6L, "GET", "/api/gadget/me"), listOf(me["service"], me["verb"], me["path"]))
        assertEquals(listOf("x-app-id", "x-request-id"), me["headers"])
        link.awaitNamed()

        vm.invoke("a", "lamp.set", mapOf("on" to true))
        assertEquals(mapOf("id" to "a", "ok" to true, "payload" to mapOf("on" to true)), vm.nextResult())
        vm.invoke(7, "device.guide")
        assertEquals(
            mapOf("id" to 7L, "ok" to true, "payload" to mapOf("format" to "markdown", "guide" to LinkHarness.CONFIG.guide)),
            vm.nextResult(),
        )
        vm.tell("send", mapOf("event" to "link.unpaired"))
        assertEnds(LinkEnd.UNPAIRED, end)
        assertEquals(listOf("unpaired pairing-1"), link.told.toList())
        vm.next("closed")
        assertTrue("invoke lamp.set" in link.logged)
    }

    @Test
    fun `a corrupted handshake registers nothing`() = runs("corrupt" to true) { vm ->
        assertEnds(LinkEnd.NETWORK_FAILURE, link(vm).start(this))
        assertEquals(listOf("upgrade", "closed"), vm.rest().map { it["event"] })
    }

    @Test
    fun `each refusal of the upgrade has its end, and none is followed`() {
        val ends = mapOf(
            401 to LinkEnd.UNAUTHORIZED, 403 to LinkEnd.FORBIDDEN,
            502 to LinkEnd.VM_UNREACHABLE, 503 to LinkEnd.VM_UNREACHABLE, 504 to LinkEnd.VM_UNREACHABLE,
            500 to LinkEnd.NETWORK_FAILURE, 302 to LinkEnd.NETWORK_FAILURE, 307 to LinkEnd.NETWORK_FAILURE,
        )
        for ((status, expected) in ends) runs("status" to status) { vm ->
            assertEnds(expected, link(vm).start(this))
            assertEquals("$status", listOf("upgrade"), vm.rest().map { it["event"] })
        }
    }

    @Test
    fun `a VM that is not there is a network failure`() = runs { vm ->
        vm.close()
        assertEnds(LinkEnd.NETWORK_FAILURE, link(vm).start(this))
    }

    @Test
    fun `an extension the gadget did not offer ends the connection`() = runs("extension" to "permessage-deflate") { vm ->
        assertEnds(LinkEnd.NETWORK_FAILURE, link(vm).start(this))
    }

    @Test
    fun `a refused registration or control stream ends the session`() {
        val ends = mapOf(
            ("register" to "refuse") to LinkEnd.REGISTRATION_REFUSED,
            ("register" to "error") to LinkEnd.REGISTRATION_REFUSED,
            ("control_status" to 403) to LinkEnd.FORBIDDEN,
            ("control_status" to 500) to LinkEnd.CLOSED,
        )
        for ((option, expected) in ends) runs(option) { vm ->
            val link = link(vm)
            assertEnds(expected, link.start(this))
            assertTrue(link.told.isEmpty())
        }
    }

    @Test
    fun `without a name for the Muse the session goes on`() = runs("me_status" to 404) { vm ->
        val link = link(vm)
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitLog(1, "no name for the Muse: HTTP 404")
        vm.invoke("a", "lamp.set", mapOf("on" to true))
        assertEquals("a", vm.nextResult()["id"])
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
        assertEquals(listOf("registered"), link.told.toList())
    }

    @Test
    fun `a removal before a bad length still counts`() {
        val removal = Json.write(mapOf("event" to "node.unpaired")).toByteArray()
        val message = byteArrayOf(removal.size.toByte(), 0, 0, 0) + removal
        val badLength = byteArrayOf(-1, -1, -1, -1)
        for ((bytes, expected) in listOf(message + badLength to LinkEnd.UNPAIRED, badLength + message to LinkEnd.CLOSED)) {
            runs { vm ->
                val end = link(vm).start(this)
                vm.tell("bytes", hex(bytes))
                assertEnds(expected, end)
            }
        }
    }

    @Test
    fun `what a command gets wrong becomes an error result`() = runs { vm ->
        val commands = listOf(
            LinkHarness.lamp(),
            Command("test.throw", "x") { throw IllegalStateException(LinkHarness.THROWN) },
            Command("test.error", "x") { TODO(LinkHarness.THROWN) },
            Command("test.slow", "x", timeout = 50.milliseconds) { awaitCancellation() },
            Command("test.wait", "x") { awaitCancellation() },
            Command("test.odd", "x") { CommandResult.ok(mapOf(LinkHarness.PAYLOAD to Any())) },
            Command("test.big", "x") { CommandResult.ok(mapOf("text" to LinkHarness.PAYLOAD.repeat(20_000))) },
            Command("test.refuse", "x") { CommandResult.error("no: ${LinkHarness.PAYLOAD}") },
            Command("test.half", "x") { throw CommandException("a\uD83D") },
            Command("test.strict", "x") { CommandResult.error("unknown: ${it.unknown.joinToString()}") },
        )
        val link = link(vm, commands)
        val end = link.start(this)
        link.awaitRegisteredWithOtherCommands(vm)

        fun error(command: Any?, params: Any? = emptyMap<String, Any?>(), vararg more: Pair<String, Any?>): Any? {
            vm.invoke("x", command, params, *more)
            val result = vm.nextResult()
            assertEquals(listOf("x", false), listOf(result["id"], result["ok"]))
            assertEquals(setOf("id", "ok", "error"), result.keys)
            return result["error"]
        }
        assertEquals("unknown command", error("lamp.get"))
        assertEquals("unknown command", error(null))
        assertEquals("command must be a string", error(listOf("lamp.set")))
        assertEquals("on is required", error("lamp.set"))
        assertEquals("on is required", error("lamp.set", "not an object"))
        assertEquals("on must be a boolean", error("lamp.set", mapOf("on" to LinkHarness.PARAM)))
        assertEquals("brightness must be an integer", error("lamp.set", mapOf("on" to true, "brightness" to 1.5)))
        assertEquals("brightness must be an integer", error("lamp.set", mapOf("on" to true, "brightness" to true)))
        for (name in listOf("test.throw", "test.error", "test.odd", "test.big", "test.half")) {
            assertEquals("command failed", error(name))
        }
        assertEquals("timeout", error("test.slow"))
        assertEquals("timeout", error("test.wait", emptyMap<String, Any?>(), "timeout_ms" to 50))
        assertEquals("no: ${LinkHarness.PAYLOAD}", error("test.refuse"))
        assertEquals("unknown: colour", error("test.strict", mapOf("colour" to LinkHarness.PARAM, "size" to null)))

        // Nothing answers an invoke without an id or with one over 1024 characters, and the session is still good.
        val longest = "i".repeat(1022)
        vm.tell(
            "send", PythonVm.invocation(null, "lamp.set"), PythonVm.invocation("", "lamp.set"),
            PythonVm.invocation(longest + "i", "lamp.set"), PythonVm.invocation(longest, "lamp.set", mapOf("on" to false)),
        )
        assertEquals(mapOf("id" to longest, "ok" to true, "payload" to mapOf("on" to false)), vm.nextResult())

        assertEquals("unknown command", error("a.b\nregistered \u00e9" + "x".repeat(100)))
        assertTrue("invoke a.b?registered ?" + "x".repeat(48) in link.logged)
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
        assertTrue(link.logged.any { it.startsWith("test.throw failed (IllegalStateException)") })
    }

    private fun LinkHarness.awaitRegisteredWithOtherCommands(vm: PythonVm) {
        for (kind in listOf("upgrade", "handshake", "request")) vm.next(kind)
        // The seeded failure of the comparison in the VM: these are not the commands it knows.
        assertEquals(false, vm.next("register")["as_expected"])
        vm.next("request")
        awaitLog(1, "registered")
    }

    @Test
    fun `a fifth command waits, and never runs once the pairing is replaced`() {
        for (replaced in listOf(true, false)) runs { vm ->
            val gate = CompletableDeferred<Unit>()
            val ran = CopyOnWriteArrayList<Boolean>()
            val link = link(vm, listOf(LinkHarness.lamp {
                ran += it.boolean("on")
                gate.await()
                CommandResult.ok()
            }))
            val end = link.start(this)
            link.awaitRegistered()
            repeat(4) { vm.invoke("$it", "lamp.set", mapOf("on" to true)) }
            vm.invoke("queued", "lamp.set", mapOf("on" to false))
            link.awaitLog(5, "invoke lamp.set")
            while (ran.size < 4) Thread.sleep(2)
            Thread.sleep(50)
            assertEquals(List(4) { true }, ran)
            if (replaced) {
                withContext(link.owner) {
                    gate.complete(Unit)
                    link.pairing.value = "pairing-2"
                }
                assertEnds(LinkEnd.PAIRING_GONE, end)
                assertEquals(listOf("closed"), vm.rest().map { it["event"] })
                assertEquals(4, ran.size)
            } else {
                gate.complete(Unit)
                assertEquals(setOf("0", "1", "2", "3", "queued"), List(5) { vm.nextResult()["id"] }.toSet())
                assertEquals(listOf(true, true, true, true, false), ran)
                vm.tell("close")
                assertEnds(LinkEnd.CLOSED, end)
            }
        }
    }

    /** Lets sends through one at a time once [held], until the connection ends. */
    private class SlowSocket(private val socket: LinkSocket) : LinkSocket by socket {
        @Volatile var held: CompletableDeferred<Unit>? = null
        @Volatile var waiting = 0

        override suspend fun send(message: ByteArray) {
            waiting++
            held?.await()
            socket.send(message)
        }

        override suspend fun close() {
            letGo()
            socket.close()
        }

        override fun abort() {
            letGo()
            socket.abort()
        }

        private fun letGo() {
            held?.completeExceptionally(IOException("ended"))
        }
    }

    @Test
    fun `a send that waits sends nothing once the pairing is replaced`() {
        for (replaced in listOf(true, false)) runs { vm ->
            lateinit var socket: SlowSocket
            val link = link(vm) { SlowSocket(it).also { slow -> socket = slow } }
            val end = link.start(this)
            link.awaitRegistered()
            link.awaitNamed()
            val gate = CompletableDeferred<Unit>()
            socket.held = gate
            socket.waiting = 0
            vm.invoke("first", "lamp.set", mapOf("on" to true))
            link.awaitLog(1, "lamp.set ok")
            while (socket.waiting < 1) Thread.sleep(2)
            vm.invoke("second", "lamp.set", mapOf("on" to true))
            link.awaitLog(2, "lamp.set ok")
            withContext(link.owner) {} // Now the second result waits for the lock.
            withContext(link.owner) {
                // In this order the waiting send is next in line, before the session hears of the change.
                gate.complete(Unit)
                if (replaced) link.pairing.value = "pairing-2"
            }
            if (replaced) {
                assertEnds(LinkEnd.PAIRING_GONE, end)
                // The first may have left before the connection was cut.
                assertFalse("second" in vm.rest().map { (it["message"] as? Map<*, *>)?.get("id") })
            } else {
                assertEquals("first", vm.nextResult()["id"])
                assertEquals("second", vm.nextResult()["id"])
                vm.tell("close")
                assertEnds(LinkEnd.CLOSED, end)
            }
        }
    }

    @Test
    fun `a pairing already replaced does not connect, and an idle session ends with its pairing`() = runs { vm ->
        val late = link(vm)
        late.pairing.value = "pairing-2"
        assertEnds(LinkEnd.PAIRING_GONE, late.start(this))
        assertEquals(0, late.connects.get())
        val idle = link(vm)
        val end = idle.start(this)
        idle.awaitRegistered()
        idle.pairing.value = null
        assertEnds(LinkEnd.PAIRING_GONE, end)
        assertEquals("closed", vm.next("closed")["event"])
    }

    @Test
    fun `cancelling closes the connection`() = runs { vm ->
        val link = link(vm)
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        end.cancelAndJoin()
        assertEquals(1000L, vm.next("closed")["code"])
        try {
            link.session.request(Service.GADGET, "GET", "/api/gadget/me")
            fail("a request on a session that is over")
        } catch (_: LinkRequestException) {
        }
    }

    /** Tells of each [receive] and [send], with its number from 1. With [slowClose], [close] takes until [abort], or 5 s. */
    private class WatchedSocket(private val socket: LinkSocket) : LinkSocket by socket {
        var beforeReceive: (Int) -> Unit = {}
        var afterReceive: (Int) -> Unit = {}
        var afterSend: (Int) -> Unit = {}
        var slowClose = false
        val closing = CompletableDeferred<Unit>()
        val aborted = CompletableDeferred<Unit>()
        @Volatile var received = 0
        @Volatile var sent = 0

        override suspend fun receive(): ByteArray {
            beforeReceive(received + 1)
            return socket.receive().also { afterReceive(++received) }
        }

        override suspend fun send(message: ByteArray) {
            socket.send(message)
            afterSend(++sent)
        }

        override suspend fun close() {
            closing.complete(Unit)
            if (slowClose) withTimeoutOrNull(5_000) { aborted.await() }
            socket.close()
        }

        override fun abort() {
            aborted.complete(Unit)
            socket.abort()
        }
    }

    @Test
    fun `a removal meant for a replaced pairing does not reach the new one`() = runs { vm ->
        lateinit var socket: WatchedSocket
        val link = link(vm, unheard = true) { WatchedSocket(it).also { watched -> socket = watched } }
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        socket.afterReceive = { link.pairing.value = "pairing-2" }
        vm.tell("send", mapOf("event" to "link.unpaired"))
        assertEnds(LinkEnd.PAIRING_GONE, end)
        assertTrue(link.told.isEmpty())
        assertEquals("pairing-2", link.pairing.value)
    }

    @Test
    fun `a message after one whose callback replaced the pairing is not handled`() = runs { vm ->
        val link = link(vm, unheard = true, commands = listOf(LinkHarness.lamp()))
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        // The first message is handled up to its log line, on the owner's thread.
        link.onLog = { if (it == "invoke lamp.set") link.pairing.value = "pairing-2" }
        vm.tell("send", PythonVm.invocation("a", "lamp.set", mapOf("on" to true)), mapOf("event" to "link.unpaired"))
        assertEnds(LinkEnd.PAIRING_GONE, end)
        assertTrue(link.told.isEmpty())
        assertEquals(listOf("closed"), vm.rest().map { it["event"] })
    }

    @Test
    fun `a pairing replaced before the Muse's name came is not told it`() = runs { vm ->
        // After message 2: the control stream's head, the answer to link.register, and the name in two frames.
        val link = link(vm, unheard = true) { socket ->
            WatchedSocket(socket).also { it.beforeReceive = { n -> if (n == 6) replacePairing() } }
        }
        val end = link.start(this)
        link.awaitRegistered()
        withContext(link.owner) {}
        while (link.pairing.value == "pairing-1") Thread.sleep(2)
        repeat(10) { withContext(link.owner) {} }
        vm.tell("close")
        assertEnds(LinkEnd.PAIRING_GONE, end)
        assertEquals(listOf("registered"), link.told.toList())
    }

    private fun replacePairing() { harnesses.last().pairing.value = "pairing-2" }

    @Test
    fun `a refusal for a replaced pairing says nothing of the new one`() = runs("control_status" to 403) { vm ->
        // The second message is the control stream's head.
        val link = link(vm, unheard = true) { socket ->
            WatchedSocket(socket).also { it.afterReceive = { n -> if (n == 2) replacePairing() } }
        }
        assertEnds(LinkEnd.PAIRING_GONE, link.start(this))
    }

    @Test
    fun `a pairing replaced during the handshake does not finish it`() = runs { vm ->
        lateinit var socket: WatchedSocket
        val link = link(vm, unheard = true) { inner ->
            WatchedSocket(inner).also { socket = it; it.afterReceive = { replacePairing() } }
        }
        assertEnds(LinkEnd.PAIRING_GONE, link.start(this))
        assertEquals(1, socket.sent)
        assertEquals(listOf("upgrade", "closed"), vm.rest().map { it["event"] })
    }

    @Test
    fun `a pairing replaced halfway through a long result ends it there`() = runs { vm ->
        lateinit var socket: WatchedSocket
        val big = Command("test.big", "x") { CommandResult.ok(mapOf("text" to "x".repeat(200_000))) }
        val link = link(vm, listOf(big), unheard = true) { WatchedSocket(it).also { watched -> socket = watched } }
        val end = link.start(this)
        link.awaitRegisteredWithOtherCommands(vm)
        link.awaitNamed()
        val before = socket.sent
        socket.afterSend = { replacePairing() }
        vm.invoke("a", "test.big")
        assertEnds(LinkEnd.PAIRING_GONE, end)
        assertEquals(before + 1, socket.sent)
    }

    @Test
    fun `a connection is cut, not closed in order, once its pairing is gone`() {
        for (goneFirst in listOf(true, false)) runs { vm ->
            lateinit var socket: WatchedSocket
            val link = link(vm) { WatchedSocket(it).also { watched -> socket = watched } }
            val end = link.start(this)
            link.awaitRegistered()
            link.awaitNamed()
            socket.slowClose = true
            if (!goneFirst) {
                end.cancel()
                socket.closing.await()
                assertFalse(socket.aborted.isCompleted)
            }
            link.pairing.value = "pairing-2"
            end.join()
            assertTrue(socket.aborted.isCompleted)
            vm.next("closed")
        }
    }

    @Test
    fun `a slot granted before the pairing was replaced starts nothing after it`() {
        for (removed in listOf(false, true)) runs { vm ->
            val pool = HeldDispatcher()
            val ran = AtomicInteger()
            val lamp = LinkHarness.lamp {
                ran.incrementAndGet()
                CommandResult.ok()
            }
            val link = link(vm, listOf(lamp), unheard = true, pool = pool)
            link.forgets = !removed
            val end = link.start(this)
            link.awaitRegistered()
            link.awaitNamed()
            vm.invoke("a", "lamp.set", mapOf("on" to true))
            link.awaitLog(1, "invoke lamp.set")
            if (removed) {
                // Its owner has not changed the pairing yet, and the session refuses all the same.
                vm.tell("send", mapOf("event" to "link.unpaired"))
                assertEnds(LinkEnd.UNPAIRED, end)
                assertEquals("pairing-1", link.pairing.value)
            } else {
                link.pairing.value = "pairing-2"
            }
            pool.release()
            link.awaitLog(1, "lamp.set not run: its pairing is gone")
            assertEquals(0, ran.get())
            end.cancelAndJoin()
        }
    }

    @Test
    fun `a session cancelled as its connection opens closes it`() = runs { vm ->
        val link = link(vm)
        lateinit var end: Deferred<LinkEnd>
        val started = CompletableDeferred<Unit>()
        link.afterConnect = {
            runBlocking { started.await() }
            end.cancel()
        }
        end = link.start(this)
        started.complete(Unit)
        end.join()
        vm.next("upgrade")
        vm.next("closed")
    }

    @Test
    fun `an exception while answering costs only that command`() = runs { vm ->
        val link = link(vm)
        val end = link.start(this)
        link.awaitRegistered()
        link.onLog = { check(it != "invoke lamp.bad") { LinkHarness.THROWN } }
        vm.invoke("a", "lamp.bad")
        assertEquals(mapOf("id" to "a", "ok" to false, "error" to "command failed"), vm.nextResult())
        vm.invoke("b", "lamp.set", mapOf("on" to true))
        assertEquals("b", vm.nextResult()["id"])
        assertTrue("answering failed: IllegalStateException" in link.logged)
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
    }

    @Test
    fun `a time limit outside Long is no limit`() = runs { vm ->
        val link = link(vm, listOf(LinkHarness.lamp { delay(100); CommandResult.ok() }))
        val end = link.start(this)
        link.awaitRegistered()
        for (limit in listOf(BigInteger.ONE.shiftLeft(64) + BigInteger.ONE, -BigInteger.ONE.shiftLeft(64) + BigInteger.ONE, 0, -1)) {
            vm.invoke("a", "lamp.set", mapOf("on" to true), "timeout_ms" to limit)
            assertEquals("$limit", true, vm.nextResult()["ok"])
        }
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
    }

    @Test
    fun `answers the VM does not take stop the reading of more invokes`() = runs { vm ->
        lateinit var socket: SlowSocket
        val link = link(vm) { SlowSocket(it).also { slow -> socket = slow } }
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        val gate = CompletableDeferred<Unit>()
        socket.held = gate
        val most = CommandRunner.SLOTS + CommandRunner.MAX_WAITING + 60
        vm.tell("send", *Array(most + 40) { PythonVm.invocation(it + 1, "a.b") })
        link.awaitLog(most, "invoke a.b")
        repeat(3) { withContext(link.owner) {} }
        val read = link.logged.count { it == "invoke a.b" }
        gate.complete(Unit)
        assertEquals(most, read)
        assertEquals((1L..most + 40).toList(), List(most + 40) { vm.nextResult()["id"] })
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
    }

    @Test
    fun `a burst of commands all run, and those over the limit are told busy`() = runs { vm ->
        val pool = HeldDispatcher()
        val link = link(vm, pool = pool)
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        val most = CommandRunner.SLOTS + CommandRunner.MAX_WAITING
        assertTrue(most >= 200)
        vm.tell("send", *Array(most + 20) { PythonVm.invocation(it + 1, "lamp.set", mapOf("on" to true), "timeout_ms" to 60_000) })
        assertEquals((most + 1L..most + 20).toList(), List(20) { vm.nextResult().also { assertEquals("busy", it["error"]) }["id"] })
        pool.release()
        assertEquals((1L..most).toSet(), List(most) { vm.nextResult().also { assertEquals(true, it["ok"]) }["id"] }.toSet())
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
    }

    @Test
    fun `a removal is read while as many commands wait as may`() = runs { vm ->
        val link = link(vm, pool = HeldDispatcher())
        val end = link.start(this)
        link.awaitRegistered()
        val many = Array(CommandRunner.SLOTS + CommandRunner.MAX_WAITING + 100) {
            PythonVm.invocation(it + 1, "lamp.set", mapOf("on" to true))
        }
        vm.tell("send", *many, mapOf("event" to "link.unpaired"))
        assertEquals(LinkEnd.UNPAIRED, withTimeout(4_000) { end.await() })
    }

    /** A session with a VM in memory, on the test's virtual clock. */
    private fun TestScope.memorySession(
        socket: LinkSocket, owner: CoroutineDispatcher = StandardTestDispatcher(testScheduler),
        pairing: MutableStateFlow<String?> = MutableStateFlow("pairing-1"), events: LinkEvents = object : LinkEvents {},
    ): LinkSession {
        val runner = CommandRunner(emptyList())
        return LinkSession(
            LinkTarget("vm.test", "vm", "bearer"), LinkRegistration(LinkHarness.CONFIG, "gadget-000001", runner), runner,
            "pairing-1", pairing, { _, _, own -> own(socket) }, owner, events,
        )
    }

    @Test
    fun `a removed gadget's connection is cut although its pairing is still there`() = runTest {
        val vm = MemoryVm().apply { closeMillis = 1_000 }
        val end = async { memorySession(vm).run() }
        delay(1)
        vm.removeGadget()
        assertEquals(LinkEnd.UNPAIRED, end.await())
        assertEquals("aborted", vm.ended)
    }

    @Test
    fun `a removal is told as one, even if the change of the pairing is heard of inside the callback`() = runTest {
        val vm = MemoryVm()
        val pairing = MutableStateFlow<String?>("pairing-1")
        val forget = object : LinkEvents {
            override fun onUnpaired(pairingId: String) {
                pairing.value = null
            }
        }
        val end = async(start = CoroutineStart.UNDISPATCHED) { memorySession(vm, DirectDispatcher, pairing, forget).run() }
        vm.removeGadget()
        assertEquals(LinkEnd.UNPAIRED, end.await())
    }

    @Test
    fun `a VM that does not answer the registration in 30 s is left, and one that did is not`() = runTest {
        val vm = MemoryVm()
        val deaf = object : LinkSocket by vm {
            private var messages = 0

            // The handshake and no more.
            override suspend fun send(message: ByteArray) {
                if (++messages <= 2) vm.send(message)
            }
        }
        assertEquals(LinkEnd.CLOSED, memorySession(deaf).run())
        assertEquals(30_000L, currentTime)
        assertEquals("closed", vm.ended)

        val good = async { memorySession(MemoryVm()).run() }
        delay(100_000)
        assertTrue(good.isActive)
        good.cancelAndJoin()
    }

    @Test
    fun `a request cancelled halfway through its sending does not harm the session`() = runTest {
        val socket = SlowSocket(MemoryVm())
        val session = memorySession(socket)
        val end = async { session.run() }
        delay(1)
        val gate = CompletableDeferred<Unit>()
        socket.held = gate
        val request = launch { session.request(Service.DAEMON, "GET", "/nothing") }
        delay(1)
        request.cancel()
        delay(1)
        gate.complete(Unit)
        assertEquals(200, session.request(Service.GADGET, "GET", "/api/gadget/me").status)
        end.cancelAndJoin()
    }

    @Test
    fun `a request that cannot send its reset ends a second later without`() = runTest {
        val socket = SlowSocket(MemoryVm())
        val session = memorySession(socket)
        val end = async { session.run() }
        delay(1)
        val start = currentTime
        val first = async { runCatching { session.request(Service.DAEMON, "GET", "/nothing", timeoutMillis = 50) } }
        delay(1)
        val gate = CompletableDeferred<Unit>()
        socket.held = gate
        val second = launch { runCatching { session.request(Service.DAEMON, "GET", "/nothing") } }
        val result = withTimeoutOrNull(10_000) { first.await() }
        gate.complete(Unit)
        assertTrue("$result", result?.exceptionOrNull() is LinkRequestException)
        assertEquals(1_050L, currentTime - start)
        second.cancelAndJoin()
        end.cancelAndJoin()
    }

    @Test
    fun `a second answer to the registration changes nothing`() = runs("register" to "twice") { vm ->
        val link = link(vm)
        val end = link.start(this)
        link.awaitRegistered()
        link.awaitNamed()
        vm.invoke("a", "lamp.set", mapOf("on" to true))
        assertEquals("a", vm.nextResult()["id"]) // With no second request for the name before it.
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
        assertTrue(link.told.isEmpty())
    }

    /** A VM in this process that, after the handshake, has a message ready at every [receive], [count] times. */
    private class EagerVm(private val count: Int) : LinkSocket {
        private val responder = NoiseXxResponder()
        private var vm: VmLink? = null
        private var messages = 0
        @Volatile var given = 0

        override suspend fun send(message: ByteArray) {
            when (++messages) {
                1 -> responder.readMessage1(message)
                2 -> {
                    responder.readMessage3(message)
                    vm = VmLink(responder.split())
                }
            }
        }

        override suspend fun receive(): ByteArray {
            val vm = vm ?: return responder.writeMessage2()
            if (++given > count) throw IOException("no more")
            return vm.seal(VmLink.reset(99, 0, "")).single()
        }

        override suspend fun close() = Unit

        override fun abort() = Unit
    }

    @Test
    fun `a VM that always has more to say leaves the owner's thread to others too`() = runBlocking {
        val vm = EagerVm(count = 2_000)
        val runner = CommandRunner(emptyList())
        val owner = Dispatchers.Default.limitedParallelism(1)
        lateinit var other: Deferred<Int>
        val session = LinkSession(
            LinkTarget("vm.test", "vm", "bearer"), LinkRegistration(LinkHarness.CONFIG, "gadget-000001", runner), runner,
            "pairing-1", MutableStateFlow("pairing-1"), { _, _, own -> own(vm) }, owner,
            log = { if (it.startsWith("sent")) other = async(owner) { vm.given } },
        )
        assertEquals(LinkEnd.CLOSED, session.run())
        assertTrue(other.await() < 100)
    }

    /** Once [breaking], sends fail, but only after [breaking] messages came; the last of those is given after that. */
    private class BreakingSocket(private val socket: LinkSocket) : LinkSocket by socket {
        @Volatile var breaking = 0
        private var received = 0
        private val allCame = CompletableDeferred<Unit>()
        private val aborted = CompletableDeferred<Unit>()

        override suspend fun send(message: ByteArray) {
            if (breaking == 0) return socket.send(message)
            allCame.await()
            throw IOException("broken")
        }

        override fun abort() {
            aborted.complete(Unit)
            socket.abort()
        }

        override suspend fun receive(): ByteArray = socket.receive().also {
            if (breaking > 0 && ++received == breaking) {
                allCame.complete(Unit)
                if (received > 1) aborted.await()
            }
        }
    }

    @Test
    fun `a failed send ends the session, but not before what was received is read`() {
        for (removed in listOf(true, false)) runs { vm ->
            lateinit var socket: BreakingSocket
            val link = link(vm) { BreakingSocket(it).also { breaking -> socket = breaking } }
            val end = link.start(this)
            link.awaitRegistered()
            link.awaitNamed()
            socket.breaking = if (removed) 2 else 1
            vm.invoke("lost", "lamp.set", mapOf("on" to true))
            if (removed) vm.tell("send", mapOf("event" to "link.unpaired"))
            assertEnds(if (removed) LinkEnd.UNPAIRED else LinkEnd.CLOSED, end)
            assertTrue("send failed: IOException" in link.logged)
        }
    }

    @Test
    fun `an unanswered request times out and is reset`() = runs { vm ->
        val link = link(vm)
        val end = link.start(this)
        link.awaitRegistered()
        try {
            link.session.request(Service.DAEMON, "GET", "/nothing", timeoutMillis = 50)
            fail("an answer from nowhere")
        } catch (_: LinkRequestException) {
        }
        assertEquals(0L, vm.next("request")["service"])
        vm.next("reset")
        try {
            link.session.request(Service.GADGET, "GET", "/api/gadget/me", maxBytes = 10)
            fail("a response over the limit")
        } catch (_: LinkRequestException) {
        }
        vm.tell("close")
        assertEnds(LinkEnd.CLOSED, end)
    }

    @Test
    fun `the check of the log finds a token`() {
        assertFalse(LinkHarness.leaks(listOf("connected", "bearer ${LinkHarness.BEARER}")).isEmpty())
        assertTrue(LinkHarness.leaks(listOf("connected")).isEmpty())
    }
}
