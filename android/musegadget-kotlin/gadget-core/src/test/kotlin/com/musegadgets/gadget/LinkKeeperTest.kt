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
import com.musegadgets.gadget.GadgetState.Loading
import com.musegadgets.gadget.GadgetState.NotPaired
import com.musegadgets.gadget.GadgetState.Offline
import com.musegadgets.gadget.GadgetState.Stopped
import com.musegadgets.gadget.GadgetState.StorageUnavailable
import com.musegadgets.gadget.GadgetState.Unreadable
import com.musegadgets.gadget.LinkKeeperHarness.Companion.never
import com.musegadgets.gadget.LinkKeeperHarness.Companion.pairing
import com.musegadgets.gadget.LinkKeeperHarness.Companion.record
import com.musegadgets.gadget.LinkKeeperHarness.Companion.vm
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The keep-connected loop on a virtual clock, with the servers in memory. */
@OptIn(ExperimentalCoroutinesApi::class)
class LinkKeeperTest {
    private val connected = Connected("Mia's Muse")
    private val connecting = Offline(WaitingFor.Connection)
    private val removed = NotPaired(NotPairedReason.RemovedByMuse)
    private val unconfined = CoroutineScope(Dispatchers.Unconfined)

    private fun gadget(
        store: FakeStore = FakeStore(record().encode()),
        body: suspend TestScope.(LinkKeeperHarness) -> Unit,
    ) = runTest {
        val gadget = LinkKeeperHarness(this, store)
        try {
            body(gadget)
        } finally {
            gadget.link.stop()
        }
        assertEquals(emptyList<String>(), gadget.logged.filter { "synthetic" in it || "bearer" in it || "Mia" in it })
    }

    private fun TestScope.seconds(count: Long) {
        advanceTimeBy(count * 1000)
        runCurrent()
    }

    private fun TestScope.start(gadget: LinkKeeperHarness) {
        gadget.link.start()
        runCurrent()
    }

    private fun refusing(status: Int): suspend () -> MemoryVm = { throw UpgradeRefusedException(status) }

    @Test
    fun `it connects, and says so in order`() = gadget { gadget ->
        assertEquals("nothing is read before the start", Loading, gadget.link.state.value)
        start(gadget)
        assertEquals(listOf(Loading, connecting, Connected(null), connected), gadget.states)
        assertEquals(
            listOf("fetch synthetic-a0", "connect hatch.metaaivm.com vm-1 bearer-vm-1"), gadget.sent.map { it.second },
        )
        assertEquals("Connected", connected.toString())
    }

    @Test
    fun `failures back off from 2 to 60 seconds, each attempt with fresh VM credentials`() = gadget { gadget ->
        gadget.connect = { throw IOException("synthetic-a0") }
        start(gadget)
        assertEquals("the clock stands still", listOf(0L), gadget.times("connect"))
        seconds(200)
        val times = listOf(0L, 2, 6, 14, 30, 62, 122, 182)
        assertEquals(times, gadget.times("connect"))
        assertEquals(times, gadget.times("fetch"))
        assertEquals("no change is told that is none", listOf(Loading, connecting), gadget.states)
    }

    @Test
    fun `after a session of 30 seconds it waits 1 second, after a shorter one the backoff`() = gadget { gadget ->
        gadget.connect = { throw IOException() }
        start(gadget)
        seconds(3)
        gadget.connect = { MemoryVm() }
        seconds(3)
        assertEquals(connected, gadget.link.state.value)
        seconds(29)
        gadget.vms[0].drop()
        runCurrent()
        assertEquals(connecting, gadget.link.state.value)
        seconds(8)
        assertEquals("35 + 8", listOf(0L, 2, 6, 43), gadget.times("connect"))
        seconds(30)
        gadget.vms[1].drop()
        seconds(1)
        assertEquals(74L, gadget.times("connect").last())
        gadget.vms[2].drop()
        seconds(2)
        assertEquals("the failures are forgotten", 76L, gadget.times("connect").last())
    }

    @Test
    fun `a device that is not taken waits 15 seconds at least`() {
        for (refusal in listOf(refusing(401), refusing(403), { MemoryVm(accepts = false) })) gadget { gadget ->
            gadget.connect = refusal
            start(gadget)
            seconds(50)
            assertEquals(listOf(0L, 15, 30, 45), gadget.times("connect"))
            assertEquals(4, gadget.times("fetch").size)
        }
    }

    @Test
    fun `a VM out of reach is woken once in 30 seconds, without holding up the next attempt`() = gadget { gadget ->
        gadget.connect = refusing(502)
        gadget.wake = { delay(5_000); WakeAnswer(200) }
        start(gadget)
        seconds(29)
        assertEquals(listOf(0L, 2, 6, 14), gadget.times("connect"))
        assertEquals(listOf(0L), gadget.times("wake vm-1 synthetic-a0"))
        assertEquals(listOf(Loading, connecting, Offline(WaitingFor.Muse)), gadget.states)
        seconds(3)
        assertEquals("with the first attempt after that", listOf(0L, 30), gadget.times("wake"))
        gadget.connect = { MemoryVm() }
        seconds(30)
        assertEquals(connected, gadget.link.state.value)
        assertEquals(2, gadget.times("wake").size)
    }

    @Test
    fun `a stop during a wake does not block the wakes after the next start`() = gadget { gadget ->
        gadget.connect = refusing(502)
        gadget.wake = { never() }
        start(gadget)
        gadget.link.stop()
        seconds(60)
        start(gadget)
        assertEquals(listOf(0L, 60), gadget.times("wake"))
    }

    @Test
    fun `an account without a VM and an API without an answer are tried again`() = gadget { gadget ->
        gadget.fetch = { FetchAnswer(emptyList(), 200) }
        start(gadget)
        assertEquals(Offline(WaitingFor.Muse), gadget.link.state.value)
        gadget.fetch = { FetchAnswer(emptyList(), null) }
        seconds(2)
        assertEquals(connecting, gadget.link.state.value)
        gadget.fetch = { throw IllegalStateException("synthetic-a0") }
        seconds(4)
        gadget.fetch = { FetchAnswer(listOf(Vm("", "bearer", "", "", true)), 200) }
        seconds(8)
        assertEquals(listOf(0L, 2, 6, 14), gadget.times("fetch"))
        assertEquals("never without a VM id", 0, gadget.times("connect").size)
    }

    @Test
    fun `a refused access token is rotated and the new one tried at once, but only once`() = gadget { gadget ->
        gadget.fetch = { FetchAnswer(listOf(vm("vm-1")), if (it == "synthetic-a0") 401 else 200) }
        start(gadget)
        assertEquals(
            listOf("fetch synthetic-a0", "refresh synthetic-r0", "fetch synthetic-a1"),
            gadget.sent.map { it.second }.dropLast(1),
        )
        assertEquals(connected, gadget.link.state.value)
        gadget.fetch = { FetchAnswer(emptyList(), 401) }
        gadget.vms[0].drop()
        seconds(2)
        assertEquals(listOf(0L, 2, 2), gadget.times("refresh"))
        assertEquals(Offline(WaitingFor.Token), gadget.link.state.value)
        seconds(14)
        assertEquals(3, gadget.times("refresh").size)
        seconds(1)
        assertEquals(listOf(0L, 2, 2, 17), gadget.times("refresh"))
    }

    @Test
    fun `a rotation without an answer is tried again after 5 minutes`() = gadget { gadget ->
        gadget.fetch = { FetchAnswer(emptyList(), 401) }
        gadget.refresh = { RefreshAnswer(null, RefreshAnswer.NO_ANSWER) }
        start(gadget)
        assertEquals(Offline(WaitingFor.Token), gadget.link.state.value)
        seconds(299)
        assertEquals(2, gadget.sent.size)
        seconds(1)
        assertEquals(listOf(0L, 300), gadget.times("refresh"))
    }

    @Test
    fun `a refused refresh token ends the pairing`() = gadget { gadget ->
        gadget.fetch = { FetchAnswer(emptyList(), 401) }
        gadget.refresh = { RefreshAnswer(null, 401) }
        start(gadget)
        assertEquals(listOf(Loading, connecting, NotPaired(NotPairedReason.TokenRevoked)), gadget.states)
        seconds(3600)
        assertEquals(2, gadget.sent.size)
    }

    @Test
    fun `tokens rotate while the link is up, and the next connection uses the new ones`() = gadget { gadget ->
        start(gadget)
        seconds(TokenRotator.ROTATE_AFTER_S - 1)
        assertEquals(0, gadget.times("refresh").size)
        seconds(301)
        assertEquals(1, gadget.times("refresh").size)
        assertEquals("synthetic-a1", GadgetRecord.decode(gadget.store.saved!!).pairing?.accessToken)
        assertEquals("the link is not touched", listOf(Loading, connecting, Connected(null), connected), gadget.states)
        assertEquals(null, gadget.vms.single().ended)
        gadget.vms[0].drop()
        seconds(1)
        assertEquals(1, gadget.times("fetch synthetic-a1").size)
        seconds(24 * 3600)
        assertEquals("every 3 hours", 9, gadget.times("refresh").size)
    }

    @Test
    fun `a token refused while the link is up ends the link`() = gadget { gadget ->
        gadget.refresh = { RefreshAnswer(null, 401) }
        start(gadget)
        seconds(TokenRotator.ROTATE_AFTER_S + 300)
        assertEquals(NotPaired(NotPairedReason.TokenRevoked), gadget.link.state.value)
        assertEquals("aborted", gadget.vms.single().ended)
    }

    @Test
    fun `behind a captive portal the token stays unused, and the usual tries go on until it lets the gadget through`() {
        val root = HeldCertificate.Builder().certificateAuthority(0).build()
        val leaf = HeldCertificate.Builder().signedBy(root).addSubjectAlternativeName("127.0.0.1").build()
        val tls = HandshakeCertificates.Builder().heldCertificate(leaf).build().sslContext()
        LoopbackServer(tls) { LoopbackServer.response(200, "<html>Sign in</html>") }.use { portal ->
            gadget(FakeStore(record(pairing().copy(accessTokenSavedAt = 0)).encode())) { gadget ->
                val api = MuseApi("agent", SystemTrust.client(), allowed = setOf(portal.url), log = {})
                val fetch = gadget.fetch
                val refresh = gadget.refresh
                gadget.fetch = { api.fetchVms(it, "") }
                gadget.refresh = { api.refresh(it, "gadget-000001", "", null) }
                start(gadget)
                // The handshake is in real time.
                suspend fun until(condition: () -> Boolean) = repeat(2_000) {
                    if (condition()) return@repeat
                    delay(100)
                    withContext(Dispatchers.IO) { Thread.sleep(2) }
                }
                until { gadget.times("fetch").size >= 3 }
                assertEquals(3, gadget.times("fetch").size)
                assertEquals(connecting, gadget.link.state.value)
                val saved = GadgetRecord.decode(gadget.store.saved!!)
                assertEquals("synthetic-r0" to null, saved.pairing?.refreshToken to saved.rotation)
                gadget.fetch = fetch
                gadget.refresh = refresh
                until { gadget.link.state.value == connected }
                assertEquals(connected, gadget.link.state.value)
            }
            assertEquals(0, portal.requests.size)
        }
    }

    @Test
    fun `the last of a stop and a start counts, though the stop still waits`() = gadget { gadget ->
        start(gadget)
        gadget.connect = { MemoryVm().apply { closeMillis = 1_000 } }
        gadget.vms.single().closeMillis = 1_000
        val stop = launch(start = CoroutineStart.UNDISPATCHED) { gadget.link.stop() }
        assertEquals(Stopped, gadget.link.state.value)
        gadget.link.start()
        seconds(5)
        assertTrue(stop.isCompleted)
        assertEquals(connected, gadget.link.state.value)
    }

    @Test
    fun `nothing is sent without a network, and the link ends with it`() = gadget { gadget ->
        gadget.network.value = null
        start(gadget)
        seconds(600)
        assertEquals(Offline(WaitingFor.Network), gadget.link.state.value)
        assertEquals(0, gadget.sent.size)
        gadget.network.value = 2
        runCurrent()
        assertEquals(connected, gadget.link.state.value)

        gadget.network.value = null
        assertEquals("before anything else runs", Offline(WaitingFor.Network), gadget.link.state.value)
        runCurrent()
        assertEquals("without a wait for a good end", "aborted", gadget.vms[0].ended)
        seconds(600)
        assertEquals(1, gadget.times("connect").size)

        gadget.network.value = 3
        runCurrent()
        gadget.network.value = 4
        runCurrent()
        assertEquals("another network, without a gap", "aborted", gadget.vms[1].ended)
        assertEquals(listOf(600L, 1200, 1200), gadget.times("connect"))
        assertEquals(connected, gadget.link.state.value)
    }

    @Test
    fun `a network that returns ends the wait before the next attempt`() = gadget { gadget ->
        gadget.connect = { throw IOException() }
        start(gadget)
        seconds(63)
        gadget.network.value = null
        seconds(5)
        gadget.network.value = 2
        runCurrent()
        assertEquals(listOf(62L, 68), gadget.times("connect").takeLast(2))
        seconds(2)
        assertEquals("and the backoff starts again", 70L, gadget.times("connect").last())
    }

    @Test
    fun `a removal by Muse holds although it cannot be saved, and is saved later`() = gadget { gadget ->
        start(gadget)
        gadget.store.faults += (1..3).associateWith { FakeStore.Fault.BEFORE }
        gadget.vms[0].removeGadget()
        runCurrent()
        assertEquals(listOf(Loading, connecting, Connected(null), connected, removed), gadget.states)
        assertTrue("the store still has it", GadgetRecord.decode(gadget.store.saved!!).pairing != null)
        seconds(60)
        assertEquals(null, GadgetRecord.decode(gadget.store.saved!!).pairing)
        seconds(3600)
        assertEquals("nothing is sent any more", 2, gadget.sent.size)
        assertEquals(removed, gadget.states.last())
    }

    @Test
    fun `a removal just before a stop is saved`() = gadget { gadget ->
        start(gadget)
        val vm = gadget.vms[0]
        // The stop comes from inside the change of state, so before the loop has done anything about the removal.
        unconfined.launch {
            gadget.link.state.first { it == removed }
            gadget.link.stop()
        }
        vm.removeGadget()
        runCurrent()
        assertEquals(null, GadgetRecord.decode(gadget.store.saved!!).pairing)
        assertEquals(removed, gadget.link.state.value)
    }

    @Test
    fun `another pairing gets its own link at once`() = gadget { gadget ->
        start(gadget)
        gadget.fetch = { FetchAnswer(listOf(vm("vm-2")), 200) }
        gadget.pairWith(pairing("p-2", token = 7))
        runCurrent()
        assertEquals("aborted", gadget.vms[0].ended)
        assertEquals(
            listOf(Pair(0L, "fetch synthetic-a7"), Pair(0L, "connect hatch.metaaivm.com vm-2 bearer-vm-2")),
            gadget.sent.drop(2),
        )
        assertEquals(
            listOf(Loading, connecting, Connected(null), connected, connecting, Connected(null), connected), gadget.states,
        )
        assertTrue(gadget.link.unpair())
        assertEquals(NotPaired(NotPairedReason.Unpaired), gadget.link.state.value)
        runCurrent()
        assertEquals("aborted", gadget.vms[1].ended)
        gadget.pairWith(pairing("p-3"))
        runCurrent()
        assertEquals(connected, gadget.link.state.value)
    }

    @Test
    fun `the old link's removal by Muse does not touch the pairing made meanwhile`() = gadget { gadget ->
        start(gadget)
        // Both are under way now, the new pairing first.
        unconfined.launch { gadget.pairWith(pairing("p-2", token = 7)) }
        gadget.vms[0].removeGadget()
        runCurrent()
        assertEquals("the removal was for another pairing", 0, gadget.logged.count { it == "Muse removed this gadget" })
        assertFalse(gadget.states.any { it is NotPaired })
        assertEquals(connected, gadget.link.state.value)
        assertEquals("p-2", GadgetRecord.decode(gadget.store.saved!!).pairing?.pairingId)
        assertEquals("synthetic-a7", gadget.keeper.record?.pairing?.accessToken)
    }

    @Test
    fun `unpairing takes effect at once although it cannot be saved, also without a start`() = gadget { gadget ->
        gadget.keeper.load()
        assertEquals(Stopped, gadget.link.state.value)
        gadget.store.faults += (1..3).associateWith { FakeStore.Fault.BEFORE }
        assertFalse(gadget.link.unpair())
        assertEquals(NotPaired(NotPairedReason.Unpaired), gadget.link.state.value)
        assertTrue(gadget.link.unpair())
        assertEquals(null, GadgetRecord.decode(gadget.store.saved!!).pairing)
        assertEquals(NotPaired(NotPairedReason.Unpaired), gadget.link.state.value)
        gadget.keeper.reset()
        assertEquals(NotPaired(NotPairedReason.NoPairing), gadget.link.state.value)
    }

    /** Every id that is told from now on. */
    private fun LinkKeeperHarness.ids() = mutableListOf<String?>().also { ids ->
        unconfined.launch { link.pairingId.collect { ids += it } }
    }

    @Test
    fun `the pairing's id changes with the owner, also when no state tells of it`() {
        lateinit var store: FakeStore
        gadget { gadget ->
            store = gadget.store
            val ids = gadget.ids()
            assertEquals("not known before the record is read", emptyList<String?>(), ids)
            start(gadget)
            assertEquals(listOf("p-1"), ids)
            gadget.pairWith(pairing(token = 1))
            assertEquals("a rotation is no new owner", listOf("p-1"), ids)
            gadget.pairWith(pairing("p-2"))
            assertEquals(listOf("p-1", "p-2"), ids)
            assertFalse(gadget.states.any { it is NotPaired })
        }
        // As after a restart.
        gadget(store) { gadget ->
            val ids = gadget.ids()
            var atNotPaired: List<String?>? = null
            unconfined.launch {
                gadget.link.state.first { it is NotPaired }
                atNotPaired = ids.toList()
            }
            gadget.keeper.load()
            store.faults += (1..3).map { store.writes + it }.associateWith { FakeStore.Fault.BEFORE }
            assertFalse(gadget.link.unpair())
            assertEquals("told before the state, though not saved", listOf("p-2", null), atNotPaired)
            assertEquals(listOf("p-2", null), ids)
        }
    }

    @Test
    fun `no id is told while the storage cannot be read, for null would have an app erase its owner's data`() {
        val locked = FakeStore(record().encode())
        locked.readable = false
        gadget(locked) { gadget ->
            val ids = gadget.ids()
            start(gadget)
            seconds(60)
            assertEquals(StorageUnavailable, gadget.link.state.value)
            assertEquals(emptyList<String?>(), ids)
            locked.readable = true
            seconds(60)
            assertEquals(listOf("p-1"), ids)
        }
        gadget(FakeStore("damaged".toByteArray())) { gadget ->
            val ids = gadget.ids()
            start(gadget)
            assertEquals(Unreadable, gadget.link.state.value)
            assertEquals(emptyList<String?>(), ids)
            gadget.keeper.reset()
            assertEquals("now there is no owner for certain", listOf<String?>(null), ids)
        }
    }

    @Test
    fun `another pairing does not wait for the failures of the last one`() = gadget { gadget ->
        gadget.connect = refusing(403)
        start(gadget)
        seconds(1)
        gadget.pairWith(pairing("p-2"))
        runCurrent()
        assertEquals(listOf(0L, 1), gadget.times("connect"))
    }

    @Test
    fun `a stop in any phase leaves nothing behind, and a start connects again`() {
        val phases = mapOf<String, suspend TestScope.(LinkKeeperHarness) -> Unit>(
            "not started" to { },
            "just started" to { it.link.start() },
            "not paired" to { it.link.unpair(); start(it) },
            "offline" to { it.network.value = null; start(it) },
            "fetching" to { it.fetch = { never() }; start(it) },
            "connecting" to { it.connect = { never() }; start(it) },
            "in the handshake" to { it.connect = { MemoryVm(answers = false) }; start(it) },
            "connected" to { start(it) },
            "waiting" to { it.connect = { throw IOException() }; start(it) },
            "waking" to { it.connect = refusing(502); it.wake = { never() }; start(it) },
            "waiting for a token" to {
                it.fetch = { FetchAnswer(emptyList(), 401) }
                it.refresh = { RefreshAnswer(null, 503) }
                start(it)
            },
        )
        val notPaired = NotPaired(NotPairedReason.Unpaired)
        for ((phase, reach) in phases) gadget { gadget ->
            gadget.keeper.load()
            reach(gadget)
            gadget.link.stop()
            assertEquals(phase, 0, gadget.jobs())
            assertTrue(phase, gadget.vms.all { it.ended != null })
            assertEquals(phase, if (phase == "not paired") notPaired else Stopped, gadget.link.state.value)
            val sent = gadget.sent.size
            val at = currentTime
            testScheduler.advanceUntilIdle()
            assertEquals("$phase: no timer is left", at, currentTime)
            gadget.network.value = 9
            runCurrent()
            assertEquals(phase, sent, gadget.sent.size)

            gadget.link.stop()
            gadget.fetch = { FetchAnswer(listOf(vm("vm-1")), 200) }
            gadget.connect = { MemoryVm() }
            gadget.pairWith(pairing("p-9"))
            start(gadget)
            assertEquals(phase, connected, gadget.link.state.value)
        }
    }

    @Test
    fun `a connection that comes up in the moment of the stop is closed`() = gadget { gadget ->
        gadget.connect = {
            delay(1)
            unconfined.launch { gadget.link.stop() }
            MemoryVm()
        }
        start(gadget)
        seconds(5)
        assertEquals("closed", gadget.vms.single().ended)
    }

    @Test
    fun `a stop waits for a rotation to be saved, but not for ever`() = gadget { gadget ->
        gadget.fetch = { FetchAnswer(emptyList(), 401) }
        val rotate = gadget.refresh
        gadget.refresh = { delay(5_000); rotate(it) }
        start(gadget)
        gadget.link.stop()
        assertEquals(5_000L, currentTime)
        assertEquals("synthetic-a1", GadgetRecord.decode(gadget.store.saved!!).pairing?.accessToken)
        gadget.refresh = { delay(20_000); RefreshAnswer(null, 503) }
        start(gadget)
        gadget.link.stop()
        assertEquals(5_000L + TokenRotator.STOP_WAIT_MS, currentTime)
    }

    @Test
    fun `starting twice makes one link, and a start right after a stop waits for the old one`() = gadget { gadget ->
        gadget.link.start()
        start(gadget)
        assertEquals(1, gadget.vms.size)
        assertEquals(1, gadget.jobs())
        val stopping = unconfined.launch { gadget.link.stop() }
        gadget.link.start()
        runCurrent()
        assertTrue(stopping.isCompleted)
        assertEquals(listOf("closed", null), gadget.vms.map { it.ended })
        assertEquals(connected, gadget.link.state.value)
        assertEquals(1, gadget.jobs())
    }

    @Test
    fun `however fast it is started and stopped, there is one link at a time`() = gadget { gadget ->
        start(gadget)
        gadget.vms[0].closeMillis = 1_000
        val stops = List(3) {
            val stop = unconfined.launch { gadget.link.stop() }
            gadget.link.start()
            stop
        }
        advanceTimeBy(999)
        runCurrent()
        assertTrue("each waits for the old link", stops.none { it.isCompleted })
        assertEquals(1, gadget.vms.size)
        seconds(1)
        assertTrue(stops.all { it.isCompleted })
        assertEquals(2, gadget.vms.size)
        assertEquals(connected, gadget.link.state.value)
        assertEquals(1, gadget.jobs())
    }

    @Test
    fun `a damaged record stops everything until it is reset`() {
        val store = FakeStore("damaged".toByteArray())
        gadget(store) { gadget ->
            start(gadget)
            seconds(3600)
            assertEquals(listOf(Loading, Unreadable), gadget.states)
            assertEquals(listOf(1, 0), listOf(store.reads, gadget.sent.size + store.writes))
            assertFalse(gadget.link.unpair())
            gadget.link.stop()
            assertEquals(Unreadable, gadget.link.state.value)
            gadget.keeper.reset()
            assertEquals(NotPaired(NotPairedReason.NoPairing), gadget.link.state.value)
        }
    }

    @Test
    fun `storage that fails at the start is read again until it works`() {
        val store = FakeStore(record().encode())
        store.readable = false
        gadget(store) { gadget ->
            start(gadget)
            seconds(29)
            assertEquals("0, 2, 6, 14", 4, store.reads)
            seconds(100)
            assertEquals("30, 62, 122", 7, store.reads)
            assertEquals(listOf(Loading, StorageUnavailable), gadget.states)
            assertEquals(0, gadget.sent.size + store.writes)
            gadget.link.stop()
            assertEquals("it stays that way", StorageUnavailable, gadget.link.state.value)
            start(gadget)
            assertEquals(StorageUnavailable, gadget.link.state.value)
            store.readable = true
            seconds(2)
            assertEquals(connected, gadget.link.state.value)
            seconds(3600)
            assertEquals(9, store.reads)
        }
    }

    @Test
    fun `a reset while the storage fails takes effect at once, and a pairing after it connects at once`() {
        val store = FakeStore(record().encode())
        store.readable = false
        gadget(store) { gadget ->
            start(gadget)
            seconds(60)
            gadget.keeper.reset()
            assertEquals(NotPaired(NotPairedReason.NoPairing), gadget.link.state.value)
            gadget.pairWith(pairing("p-2"))
            runCurrent()
            assertEquals(connected, gadget.link.state.value)
        }
    }

    @Test
    fun `unpairing reads the record first, whatever the start has come to`() {
        val starts = mapOf<String, suspend TestScope.(LinkKeeperHarness) -> Unit>(
            "before the start" to { },
            "right after it" to { it.link.start() },
            "stopped before it read" to { it.link.start(); it.link.stop() },
            "racing with a stop" to { it.link.start(); launch { it.link.stop() } },
        )
        for ((name, reach) in starts) gadget { gadget ->
            reach(gadget)
            assertTrue(name, gadget.link.unpair())
            assertEquals(name, null, GadgetRecord.decode(gadget.store.saved!!).pairing)
            assertEquals(name, NotPaired(NotPairedReason.Unpaired), gadget.link.state.value)
            start(gadget)
            seconds(60)
            assertEquals(name, NotPaired(NotPairedReason.Unpaired), gadget.link.state.value)
            assertEquals(name, 0, gadget.times("connect").size)
        }
    }

    @Test
    fun `unpairing is not said to be done while the record cannot be read`() {
        val store = FakeStore(record().encode())
        store.readable = false
        gadget(store) { gadget ->
            assertFalse(gadget.link.unpair())
            assertEquals("also without a start", StorageUnavailable, gadget.link.state.value)
            start(gadget)
            assertFalse(gadget.link.unpair())
            assertEquals(StorageUnavailable, gadget.link.state.value)
            store.readable = true
            assertTrue(gadget.link.unpair())
            assertEquals(null, GadgetRecord.decode(store.saved!!).pairing)
        }
    }

    @Test
    fun `a stop while a new install is made waits for it and saves it`() {
        val store = FakeStore()
        store.faults[1] = FakeStore.Fault.BEFORE
        gadget(store) { gadget ->
            var stop: Job? = null
            store.beforeWrite = { if (stop == null) stop = unconfined.launch { gadget.link.stop() } }
            start(gadget)
            assertTrue(stop!!.isCompleted)
            assertEquals(0, gadget.jobs())
            assertEquals(gadget.keeper.record, GadgetRecord.decode(store.saved!!))
        }
    }

    @Test
    fun `a stop writes what the store lacks`() = gadget { gadget ->
        gadget.store.faults += (1..3).associateWith { FakeStore.Fault.BEFORE }
        assertFalse(gadget.link.unpair())
        gadget.link.stop()
        assertEquals(null, GadgetRecord.decode(gadget.store.saved!!).pairing)
    }

    @Test
    fun `a store left in doubt is put right while the gadget is paired`() = gadget { gadget ->
        start(gadget)
        for (round in 1..2) {
            val writes = gadget.store.writes
            gadget.store.faults += (1..3).associate { writes + it to FakeStore.Fault.BEFORE }
            val old = gadget.keeper.record!!.pairing!!
            gadget.keeper.takeRotated(old, old.copy(refreshToken = "synthetic-r${round}"))
            assertTrue(gadget.keeper.unsaved.value)
            seconds(1)
            assertEquals(old, GadgetRecord.decode(gadget.store.saved!!).pairing)
            seconds(4)
            assertEquals("the change, then after 0, 2 and 6 seconds", writes + 3, gadget.store.writes)
            seconds(1)
            assertEquals(gadget.keeper.record, GadgetRecord.decode(gadget.store.saved!!))
            seconds(3600)
            assertEquals(writes + 4, gadget.store.writes)
        }
        assertEquals("the link is not touched", connected, gadget.link.state.value)
        assertEquals(1, gadget.vms.size)
    }

    @Test
    fun `a rotation without an answer is repeated only when the access token is refused`() = gadget { gadget ->
        start(gadget)
        gadget.refresh = { RefreshAnswer(null, 503) }
        seconds(TokenRotator.ROTATE_AFTER_S + 700)
        val unused = gadget.times("refresh").size
        assertEquals("one that was certainly not used is", 3, unused)
        gadget.refresh = { RefreshAnswer(null, RefreshAnswer.NO_ANSWER) }
        seconds(3600)
        gadget.vms[0].drop()
        seconds(1)
        assertEquals("the old access token still works", connected, gadget.link.state.value)
        assertEquals(unused + 1, gadget.times("refresh").size)

        gadget.refresh = LinkKeeperHarness.ROTATE
        gadget.fetch = { FetchAnswer(listOf(vm("vm-1")), if (it == "synthetic-a0") 401 else 200) }
        gadget.vms[1].drop()
        seconds(2)
        assertEquals(unused + 2, gadget.times("refresh").size)
        assertEquals(1, gadget.times("fetch synthetic-a1").size)
        assertEquals(connected, gadget.link.state.value)
    }

    /** Muse's API: it takes the newest refresh token and the one before, and access tokens of the newest pair only. */
    private class Api(private val gadget: LinkKeeperHarness) {
        private var generation = 0

        /** Gateways answer 504, although refreshes reach the server. */
        var down = false
        var losesRefreshes = false

        init {
            gadget.fetch = {
                when {
                    down -> FetchAnswer(emptyList(), 504)
                    it == "synthetic-a$generation" -> FetchAnswer(listOf(vm("vm-1")), 200)
                    else -> FetchAnswer(emptyList(), 401)
                }
            }
            gadget.refresh = {
                val presented = it.removePrefix("synthetic-r").toInt()
                when {
                    generation - presented !in 0..1 -> RefreshAnswer(null, 401)
                    else -> {
                        val next = ++generation
                        if (down || losesRefreshes) RefreshAnswer(null, 504)
                        else RefreshAnswer(TokenPair("synthetic-a$next", "synthetic-r$next"), 200)
                    }
                }
            }
        }

        fun expireAccess() {
            val fetch = gadget.fetch
            gadget.fetch = { if (!down && it == "synthetic-a0") FetchAnswer(emptyList(), 401) else fetch(it) }
        }
    }

    private fun old() = record(pairing().copy(accessTokenSavedAt = LinkKeeperHarness.SAVED_AT - TokenRotator.ROTATE_AFTER_S))

    @Test
    fun `an outage of any length costs no refresh token`() {
        for (expired in listOf(false, true)) gadget(FakeStore(old().encode())) { gadget ->
            val api = Api(gadget)
            api.down = true
            if (expired) api.expireAccess()
            start(gadget)
            seconds(24 * 3600)
            assertEquals(emptyList<Long>(), gadget.times("refresh"))
            assertEquals(connecting, gadget.link.state.value)
            assertTrue("it backs off", gadget.times("fetch").size in 1_000..1_500)
            api.down = false
            seconds(60)
            assertEquals(listOf("refresh synthetic-r0"), gadget.sent.map { it.second }.filter { it.startsWith("refresh") })
            assertEquals("synthetic-a1", GadgetRecord.decode(gadget.store.saved!!).pairing?.accessToken)
            assertEquals("the new one is tried", 1, gadget.times("fetch synthetic-a1").size)
            assertEquals(connected, gadget.link.state.value)
        }
    }

    @Test
    fun `a link that drops into an outage with one answer lost already still has its pairing after it`() = gadget { gadget ->
        val api = Api(gadget)
        start(gadget)
        api.losesRefreshes = true
        seconds(TokenRotator.ROTATE_AFTER_S + 300)
        assertEquals(1, gadget.times("refresh").size)
        api.down = true
        gadget.vms[0].drop()
        seconds(24 * 3600)
        assertEquals(1, gadget.times("refresh").size)
        api.down = false
        api.losesRefreshes = false
        seconds(60)
        assertEquals(2, gadget.times("refresh").size)
        assertEquals(connected, gadget.link.state.value)
    }

    @Test
    fun `while the link is up too, tokens rotate only right after the API has answered`() = gadget { gadget ->
        val api = Api(gadget)
        start(gadget)
        api.down = true
        seconds(TokenRotator.ROTATE_AFTER_S + 3600)
        assertEquals(0, gadget.times("refresh").size)
        val fetch = gadget.fetch
        gadget.fetch = { throw IllegalStateException("synthetic-a0") }
        seconds(600)
        gadget.fetch = fetch
        api.down = false
        api.expireAccess()
        seconds(300)
        assertEquals("a refused access token is an answer too", 1, gadget.times("refresh").size)
        seconds(3600)
        assertEquals("and the API is asked only when a rotation is due", 1, gadget.times("fetch synthetic-a0").count { it > 15_000 })
        assertEquals(0, gadget.times("fetch synthetic-a1").size)
        assertEquals("the link is not touched", listOf(Loading, connecting, Connected(null), connected), gadget.states)
    }

    @Test
    fun `whatever the clock says at the start, one good answer costs one rotation at most`() {
        // Saved by a clock far behind, or read by one.
        for ((savedAt, rotations) in listOf(0L to 1, LinkKeeperHarness.SAVED_AT * 1000 to 0)) {
            for (refused in listOf(false, true)) {
                gadget(FakeStore(record(pairing().copy(accessTokenSavedAt = savedAt)).encode())) { gadget ->
                    val api = Api(gadget)
                    if (refused) api.expireAccess()
                    start(gadget)
                    seconds(3600)
                    assertEquals(connected, gadget.link.state.value)
                    assertEquals(if (refused) 1 else rotations, gadget.times("refresh").size)
                }
            }
        }
    }

    @Test
    fun `a link that is closing does not count as connected`() = gadget { gadget ->
        start(gadget)
        gadget.vms[0].closeMillis = 1_000
        val stop = unconfined.launch { gadget.link.stop() }
        gadget.link.start()
        assertEquals(connecting, gadget.link.state.value)
        runCurrent()
        assertFalse(stop.isCompleted)
        assertEquals("while it closes", connecting, gadget.link.state.value)
        seconds(1)
        assertEquals(connected, gadget.link.state.value)

        gadget.network.value = 2
        assertEquals(connecting, gadget.link.state.value)
        runCurrent()
        assertEquals(connected, gadget.link.state.value)
        assertEquals(3, gadget.vms.size)
    }

    @Test
    fun `what one attempt waited for is not told of the next link or network`() = gadget { gadget ->
        gadget.connect = refusing(502)
        start(gadget)
        assertEquals(Offline(WaitingFor.Muse), gadget.link.state.value)
        gadget.connect = { never() }
        gadget.network.value = 2
        runCurrent()
        assertEquals("a new network", connecting, gadget.link.state.value)
        gadget.connect = refusing(502)
        gadget.network.value = 3
        runCurrent()
        assertEquals(Offline(WaitingFor.Muse), gadget.link.state.value)
        gadget.connect = { MemoryVm() }
        seconds(2)
        val before = gadget.states.size
        gadget.vms[0].drop()
        runCurrent()
        assertEquals("after a link", listOf<GadgetState>(connecting), gadget.states.drop(before))
    }

    @Test
    fun `a wake that throws is only a failed wake`() = gadget { gadget ->
        gadget.connect = refusing(502)
        gadget.wake = { throw IllegalStateException("synthetic-a0") }
        start(gadget)
        seconds(30)
        assertEquals(listOf(0L, 30), gadget.times("wake"))
        assertEquals(2, gadget.logged.count { it == "waking failed: IllegalStateException" })
        gadget.connect = { MemoryVm() }
        seconds(60)
        assertEquals(connected, gadget.link.state.value)
    }

    @Test
    fun `the API and the VM are the ones setup named`() {
        val url = "https://hatch-api.meta.ai"
        val pairing = pairing().copy(preferredVmId = "vm-2", apiUrlV2 = url)
        gadget(FakeStore(record(pairing).encode())) { gadget ->
            gadget.fetch = { FetchAnswer(listOf(vm("vm-1"), vm("vm-2")), 200) }
            gadget.connect = refusing(502)
            start(gadget)
            assertEquals(
                listOf(
                    "fetch synthetic-a0$url", "connect hatch.metaaivm.com vm-2 bearer-vm-2", "wake vm-2 synthetic-a0$url",
                ),
                gadget.sent.map { it.second },
            )
        }
    }

    @Test
    fun `a changed SDK token is told of once`() = gadget { gadget ->
        fun warnings() = gadget.logged.count { "another SDK token" in it }
        gadget.connect = { throw IOException() }
        start(gadget)
        seconds(10)
        assertEquals("paired without one, and none is set", 0, warnings())
        gadget.keeper.setSdkToken("mgst" + "_" + "A".repeat(43))
        seconds(100)
        assertEquals(1, warnings())
        assertFalse(gadget.logged.any { "AAAA" in it })
    }

    @Test
    fun `a gadget too large to register does not start`() = runTest {
        val command = Command("lamp.set", "x".repeat(ControlStream.MAX_OUTBOUND_BYTES)) { CommandResult.ok() }
        val gadget = LinkKeeperHarness(this, commands = listOf(command))
        assertThrows(IllegalStateException::class.java) { gadget.link.start() }
        runCurrent()
        assertEquals(0, gadget.sent.size + gadget.jobs())
    }
}
