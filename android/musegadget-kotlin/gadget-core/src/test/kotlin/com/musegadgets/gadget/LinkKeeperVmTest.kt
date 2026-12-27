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

import com.musegadgets.gadget.GadgetState.Connected
import com.musegadgets.gadget.GadgetState.NotPaired
import com.musegadgets.gadget.GadgetState.Offline
import com.musegadgets.gadget.GadgetState.Stopped
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The keep-connected loop with its real parts, from the pairing on: HTTP and WebSockets on loopback, and tools/vm.py. */
@OptIn(ExperimentalCoroutinesApi::class)
class LinkKeeperVmTest {
    private val connected = Connected("Mia's Muse")
    private val connecting = Offline(WaitingFor.Connection)
    private val opened = mutableListOf<AutoCloseable>()

    /** The VM that answers for each id. */
    private val vms = ConcurrentHashMap<String, PythonVm>()

    /** The id and the bearer of the VM that the API lists. */
    @Volatile
    private var listed = "vm-1" to "bearer-1"
    private val api = LoopbackServer { request ->
        when (request.target) {
            "/fetch_vms" -> LoopbackServer.response(
                200, """{"vm_list":[{"vm_id":"${listed.first}","vm_url":"x","vm_auth_token":"${listed.second}"}]}""",
            )
            "/device_token/refresh" ->
                LoopbackServer.response(200, """{"access_token":"synthetic-a9","refresh_token":"synthetic-r9"}""")
            else -> LoopbackServer.response(200, "{}")
        }
    }.also { opened += AutoCloseable(it::close) }
    private val store = FakeStore(GadgetRecord(Identity("02:00:00:00:00:01")).encode())
    private val logged = CopyOnWriteArrayList<String>()
    private val states = CopyOnWriteArrayList<GadgetState>()
    private val slept = CopyOnWriteArrayList<Long>()
    private val network = MutableStateFlow<Long?>(1)
    private val http = OkHttpClient()

    @Volatile
    private var wallSeconds = 1_000_000L
    private val keeper = StateKeeper(store, log = { logged += it })
    private val museApi = MuseApi("agent/1", http, setOf(api.url), log = { logged += it })
    private val rotator = TokenRotator(keeper, museApi, wallSeconds = { wallSeconds }, log = { logged += it })

    /** Every wait is short here. */
    private val link = LinkKeeper(
        LinkHarness.CONFIG, CommandRunner(listOf(LinkHarness.lamp())) { logged += it }, keeper, rotator,
        api = MuseVmApi(museApi),
        connector = { url, bearer, own ->
            val port = vms.getValue(url.substringAfter("vm_id=")).port
            val local = url.replace(Regex("^wss://[^/]*/"), "ws://127.0.0.1:$port/")
            OkHttpConnector(http, "agent/1").connect(local, bearer, own)
        },
        network = network,
        owner = Dispatchers.Default.limitedParallelism(1),
        sleep = { millis ->
            slept += millis
            delay(if (millis > 60_000) 100 else 10)
        },
        log = { logged += it },
    )
    private val collector = CoroutineScope(Dispatchers.Unconfined)

    @Before
    fun `Python has what the VM needs`() = PythonTool.requirePackages("cryptography", "websockets")

    @After
    fun `it stops, and nothing secret was logged`() {
        runBlocking { withTimeout(20_000) { link.stop() } }
        collector.cancel()
        opened.forEach { it.close() }
        val secrets = listOf("synthetic", "bearer-", "vm_id", "Mia", api.url)
        assertEquals(emptyList<String>(), logged.filter { line -> secrets.any { it in line } })
    }

    private fun vm(id: String, vararg options: Pair<String, Any?>) = PythonVm(*options).also {
        opened += it
        vms[id] = it
    }

    /** What the phone's setup does at its end: the VM check, then the save. */
    private suspend fun pair(token: String) {
        val sink = PairingSink(keeper, museApi, "gadget-000001", null) { wallSeconds }
        val credentials = SetupCredentials("synthetic-a$token", "synthetic-r$token", "Sam", "", "", "", null)
        assertEquals(null, sink.check(credentials))
        assertTrue(sink.save(credentials))
    }

    private fun PythonVm.awaitRegistered(bearer: String) {
        assertEquals("Bearer $bearer", next("upgrade")["authorization"])
        next("handshake")
        next("request")
        assertEquals(true, next("register")["as_expected"])
        next("request")
    }

    private suspend fun await(state: GadgetState) = link.state.first { it == state }

    private fun bearers() = api.requests.filter { it.target == "/fetch_vms" }.map { it.bearer }

    private fun runs(test: suspend CoroutineScope.() -> Unit) = runBlocking {
        withTimeout(60_000) {
            keeper.load()
            collector.launch { link.state.collect { states += it } }
            test()
        }
    }

    @Test
    fun `it pairs, connects, runs a command, and is silent once Muse removed it`() = runs {
        val vm = vm("vm-1")
        link.start()
        await(NotPaired(NotPairedReason.NoPairing))
        pair("1")
        vm.awaitRegistered("bearer-1")
        await(connected)
        vm.invoke("i-1", "lamp.set", mapOf("on" to true))
        assertEquals(mapOf("id" to "i-1", "ok" to true, "payload" to mapOf("on" to true)), vm.nextResult())

        vm.tell("send", mapOf("event" to "link.unpaired"))
        await(NotPaired(NotPairedReason.RemovedByMuse))
        vm.next("closed")
        val before = api.requests.size
        delay(200)
        assertEquals("no request, although every wait is short", before, api.requests.size)
        assertEquals(emptyList<Any?>(), vm.rest())
        assertNull(GadgetRecord.decode(store.saved!!).pairing)
        assertEquals(
            listOf(
                NotPaired(NotPairedReason.NoPairing), connecting, Connected(null), connected,
                NotPaired(NotPairedReason.RemovedByMuse),
            ),
            states,
        )
    }

    @Test
    fun `a 401 fetches fresh VM credentials`() = runs {
        val refusing = vm("vm-1", "status" to 401)
        val vm = vm("vm-2")
        pair("1")
        link.start()
        assertEquals("Bearer bearer-1", refusing.next("upgrade")["authorization"])
        listed = "vm-2" to "bearer-2"
        vm.awaitRegistered("bearer-2")
        await(connected)
        assertEquals("the device token is not to blame", 0, api.requests.count { it.target == "/device_token/refresh" })
    }

    @Test
    fun `a 502 asks for one wake, and the link comes back`() = runs {
        val asleep = vm("vm-1", "status" to 502)
        pair("1")
        link.start()
        repeat(3) { asleep.next("upgrade") }
        val vm = vm("vm-1")
        vm.awaitRegistered("bearer-1")
        await(connected)
        assertTrue(Offline(WaitingFor.Muse) in states)
        val wake = api.requests.single { it.target == "/vm/wake" }
        assertEquals(listOf("synthetic-a1", """{"vm_id":"vm-1"}"""), listOf(wake.bearer, wake.body))
    }

    @Test
    fun `it follows the account to another VM`() = runs {
        val first = vm("vm-1")
        val second = vm("vm-2")
        pair("1")
        link.start()
        first.awaitRegistered("bearer-1")
        listed = "vm-2" to "bearer-2"
        first.tell("close")
        second.awaitRegistered("bearer-2")
        await(connected)
    }

    @Test
    fun `pairing again while connected drops the old link and uses the new pairing`() = runs {
        val old = vm("vm-1")
        val new = vm("vm-2")
        pair("1")
        link.start()
        old.awaitRegistered("bearer-1")
        await(connected)
        listed = "vm-2" to "bearer-2"
        pair("2")
        assertNotEquals("the old Muse is gone when the save returns", connected, link.state.value)
        old.next("closed")
        new.awaitRegistered("bearer-2")
        await(connected)
        assertEquals("the check, then the link, for each", listOf("1", "1", "2", "2").map { "synthetic-a$it" }, bearers())
        assertEquals(emptyList<Any?>(), old.rest())
    }

    @Test
    fun `the link ends with the network and returns with it`() = runs {
        val vm = vm("vm-1")
        pair("1")
        link.start()
        vm.awaitRegistered("bearer-1")
        await(connected)
        network.value = null
        assertEquals(Offline(WaitingFor.Network), link.state.value)
        vm.next("closed")
        network.value = 2
        vm.awaitRegistered("bearer-1")
        await(connected)
        assertEquals("nothing was waited for", emptyList<Long>(), slept.filter { it <= 60_000 })
    }

    @Test
    fun `a rotation leaves the link up`() = runs {
        val vm = vm("vm-1")
        pair("1")
        link.start()
        vm.awaitRegistered("bearer-1")
        await(connected)
        wallSeconds += TokenRotator.ROTATE_AFTER_S
        keeper.state.first { (it as StoredState.Ready).record.pairing?.accessToken == "synthetic-a9" }
        vm.invoke("i-1", "lamp.set", mapOf("on" to true))
        assertEquals("i-1", vm.nextResult()["id"])
        vm.tell("close")
        vm.next("closed")
        vm.awaitRegistered("bearer-1")
        assertEquals("synthetic-a9", bearers().last())
        assertEquals(1, api.requests.count { it.target == "/device_token/refresh" })
    }

    @Test
    fun `a stop closes the connection in good order and leaves nothing running`() = runs {
        val vm = vm("vm-1")
        pair("1")
        link.start()
        vm.awaitRegistered("bearer-1")
        await(connected)
        link.stop()
        assertEquals(Stopped, link.state.value)
        assertEquals(1000L, vm.next("closed")["code"])
        assertEquals(0, link.runs.children.count())
        // OkHttp forgets a call just after it has told of its end.
        while (http.dispatcher.runningCallsCount() > 0) delay(5)
        assertEquals("no connection is kept", 0, http.connectionPool.connectionCount())
        link.start()
        vm.awaitRegistered("bearer-1")
        await(connected)
    }
}
