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

import java.io.File
import kotlin.random.Random
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReconnectTest {
    private val cases = Json.parseObject(File(System.getProperty("vmSelectVectors")).readText()).objects("cases")

    private fun vms(case: Map<String, Any?>) = case.objects("vms").map {
        Vm(it.text("vm_url"), "token", it.text("vm_name"), it.text("vm_id"), it["is_default"] == true)
    }

    @Test
    fun `the VM is the one of the protocol's vectors`() {
        assertEquals(7, cases.size)
        for (case in cases) {
            @Suppress("UNCHECKED_CAST")
            val expect = case["expect"] as Map<String, Any?>
            val chosen = checkNotNull(Vm.choose(vms(case), case.text("preferred")))
            assertEquals(case.text("name"), expect["vm_name"], chosen.name)
            assertEquals(case.text("name"), expect["session_id"] ?: "", chosen.sessionId)
        }
        assertNull(Vm.choose(emptyList(), "vm"))
    }

    @Test
    fun `without the preferred VM another one is chosen`() {
        val case = cases.single { it.text("name") == "vm_id wins over the URL's label" }
        assertNotEquals("Office", Vm.choose(vms(case), null)?.name)
    }

    @Test
    fun `failures wait as in the Linux client`() {
        val floors = List(8) { 0.0 } + List(20) { 15.0 } + listOf(null) + List(3) { 0.0 }
        val expected = PythonApi.ask("backoff" to floors)["backoff"]
        val backoff = Backoff()
        val delays = floors.map { floor ->
            when (floor) {
                null -> backoff.afterSession(Backoff.HEALTHY_SESSION_MS, closed = false, refused = false)
                15.0 -> backoff.afterRepeatedRejection()
                else -> backoff.next()
            }
        }
        assertEquals(expected, delays)
    }

    @Test
    fun `a session's end decides the wait`() {
        val backoff = Backoff()
        assertEquals(2_000, backoff.afterSession(29_999, closed = true, refused = false))
        assertEquals(1_000, backoff.afterSession(30_000, closed = true, refused = false))
        assertEquals(2_000, backoff.afterSession(30_000, closed = false, refused = false))
        assertEquals(15_000, backoff.afterSession(0, closed = false, refused = true))
        assertEquals("the floor stays", 15_000, backoff.afterSession(0, closed = true, refused = false))
        assertEquals(1_000, backoff.afterSession(30_000, closed = true, refused = false))
        assertEquals(2_000, backoff.next())
    }

    @Test
    fun `wakes go when the Linux client sends them`() {
        val random = Random(7)
        var at = 0.0
        val statuses = listOf(200, 200, 401, 403, 404, 429, 429, 500, 503, 503, null)
        val events = List(3_000) { i ->
            at += listOf(0.0, 0.5, 15.0, 30.0, 37.5, 60.0, 300.0)[random.nextInt(7)]
            // Many VMs at first, to fill the table of holds.
            val vm = if (i < 1_000) random.nextInt(90) else random.nextInt(3)
            val status = statuses[random.nextInt(statuses.size)]
            val after = listOf(null, null, 0L, 45L, 700L, 86_400L)[random.nextInt(6)].takeIf { status == 429 || status == 503 }
            listOf(at, "owner-${i / 700}", "vm-$vm", status?.toLong(), after, listOf(0.0, 0.5, 1.0)[random.nextInt(3)])
        }
        val expected = PythonApi.ask("wakes" to events)["wakes"] as List<*>

        var now = 0L
        var jitter = 0.0
        val rules = WakeRules({ now }, { jitter })
        val sent = events.map { (seconds, owner, vm, status, after, fraction) ->
            now = ((seconds as Double) * 1000).toLong()
            jitter = fraction as Double
            rules.start(owner as String, vm as String).also {
                if (it) rules.answered(owner, vm, WakeAnswer((status as Long?)?.toInt(), after as Long?))
            }
        }
        assertEquals(expected, sent)
        assertTrue(sent.count { it } in 300..2_700)
    }

    private operator fun List<Any?>.component6(): Any? = this[5]

    @Test
    fun `no second wake while the clock stands still or an answer is awaited`() {
        var now = 0L
        val rules = WakeRules({ now }, { 0.0 })
        assertTrue(rules.start("a", "vm"))
        now = 1_000_000
        assertFalse("still waiting", rules.start("a", "vm"))
        rules.answered("a", "vm", null)
        assertTrue(rules.start("a", "vm"))
        rules.answered("a", "vm", WakeAnswer(200))
        repeat(3) { assertFalse(rules.start("a", "vm")) }
        now += WakeRules.INTERVAL_MS
        assertTrue(rules.start("a", "vm"))
    }

    @Test
    fun `an answer for an earlier pairing holds nothing off for the next`() {
        var now = 0L
        val rules = WakeRules({ now }, { 0.0 })
        assertTrue(rules.start("a", "vm"))
        assertFalse("one at a time, whoever's", rules.start("b", "vm"))
        rules.answered("a", "vm", WakeAnswer(404))
        assertTrue(rules.start("b", "vm"))
    }

    @Test
    fun `a wake that ends in any way leaves nobody waiting`() = runBlocking {
        var now = 0L
        var sent = 0
        val rules = WakeRules({ now }, { 0.0 })
        suspend fun wake(send: suspend () -> WakeAnswer) = rules.wake("a", "vm") { sent++; send() }

        assertEquals(200, wake { WakeAnswer(200) }?.status)
        assertNull("too early", wake { WakeAnswer(200) })
        assertEquals(1, sent)

        now += WakeRules.INTERVAL_MS
        assertTrue(runCatching { wake { throw StackOverflowError() } }.exceptionOrNull() is StackOverflowError)

        now += WakeRules.INTERVAL_MS
        val waiting = launch(start = CoroutineStart.UNDISPATCHED) { wake { awaitCancellation() } }
        assertEquals(3, sent)
        now += WakeRules.INTERVAL_MS
        assertNull("still waiting", wake { WakeAnswer(200) })
        waiting.cancelAndJoin()

        assertEquals(404, wake { WakeAnswer(404) }?.status)
        now += WakeRules.INTERVAL_MS
        assertNull("the answer counts", wake { WakeAnswer(200) })
        now += WakeRules.REFUSED_INTERVAL_MS
        assertEquals(200, wake { WakeAnswer(200) }?.status)
    }
}
