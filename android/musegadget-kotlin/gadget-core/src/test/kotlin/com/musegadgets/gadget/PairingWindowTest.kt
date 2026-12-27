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
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** The window and the setup service, on a fake Bluetooth and the test's clock. */
@OptIn(ExperimentalCoroutinesApi::class)
class PairingWindowTest {
    /** Runs tasks on [next], but keeps them while [hangs], like a thread in a call that does not return. */
    private class HangingDispatcher(private val next: CoroutineDispatcher) : CoroutineDispatcher() {
        private val waiting = mutableListOf<Pair<CoroutineContext, Runnable>>()
        var hangs = false
            set(value) {
                field = value
                if (value) return
                val tasks = waiting.toList().also { waiting.clear() }
                tasks.forEach { (context, task) -> dispatch(context, task) }
            }

        var running = false
            private set

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            if (hangs) {
                waiting += context to block
                return
            }
            next.dispatch(context) {
                val before = running
                running = true
                try {
                    block.run()
                } finally {
                    running = before
                }
            }
        }
    }

    private class Gadget(private val test: TestScope, val store: FakeStore = FakeStore()) {
        val radio = FakeRadio().apply { now = { test.currentTime } }
        val logged = mutableListOf<String>()
        var onLog: (String) -> Unit = {}
        val scope = CoroutineScope(Job())
        private val owner = StandardTestDispatcher(test.testScheduler)
        val bluetooth = HangingDispatcher(StandardTestDispatcher(test.testScheduler))
        val io = HangingDispatcher(owner)

        init {
            radio.onCall = { check(bluetooth.running) { "Bluetooth called on another thread" } }
        }

        val keeper = StateKeeper(store, DirectDispatcher, pause = {}, log = { logged += it })
        var online = true
        var reachesVm: suspend () -> Boolean = { true }
        val pairing = GadgetPairing(
            scope, owner, radio, keeper, network = { online }, version = "1.2.3", clockMillis = { test.currentTime },
            makeSink = { nodeId, sdkToken ->
                val sink = PairingSink(keeper, MuseApi("test", OkHttpClient()), nodeId, sdkToken)
                object : CredentialsSink by sink {
                    override suspend fun check(credentials: SetupCredentials) =
                        PairingFailure.AccessRefused.takeUnless { reachesVm() }
                }
            },
            io = io, log = { logged += it; onLog(it) }, bluetooth = bluetooth,
        )
        val phone = SetupVectors.phone()
        val bleName get() = keeper.record!!.identity.bleName
        val adapterNameSaved get() = GadgetRecord.decode(store.saved!!).adapterName

        fun open(timeout: Duration = 600.seconds, replace: Boolean = false): PairingWindow =
            pairing.open(timeout, replace).also { test.advanceTimeBy(100) }

        /** Writes [text] as the phone [who] does, and returns what it is told. */
        fun say(text: String, sealed: Boolean = false, who: Central = PHONE): List<String> {
            val message = if (sealed) Json.write(phone.seal(text)) else text
            read = radio.server.notified.size
            BleFraming.encode(message.toByteArray(), 185).forEach { radio.server.write(who, it) }
            return answers()
        }

        private var read = 0

        /** What the phone has been told since it was asked last, opened. */
        fun answers(): List<String> {
            test.runCurrent()
            val assembler = ChunkAssembler()
            return radio.server.notified.drop(read).also { read += it.size }.mapNotNull { assembler.feed(it.second) }.map { String(it) }.map {
                if (!it.startsWith("{")) return@map it
                val answer = Json.parseObject(it)
                if (answer["type"] == "pairing_ready") phone.ready(answer)
                if (answer["type"] == "pairing_encrypted") phone.open(answer) else it
            }
        }

        fun confirm() {
            say(phone.hello())
            assertTrue(say("""{"action":"pairing_client_finished"}""", sealed = true).single().contains("confirmed"))
        }

        /** Everything is as it was before the window, and stays so once every rename that was asked for has come. */
        fun assertReleased(name: String = "Kitchen tablet") {
            test.advanceTimeBy(radio.nameDelay)
            assertTrue(radio.openAdverts.isEmpty())
            assertTrue(radio.servers.all { it.closed })
            assertEquals(0, radio.watching)
            assertEquals(name, radio.adapterName)
            assertNull(adapterNameSaved)
        }
    }

    private companion object {
        const val PHONE = "synthetic-phone"
        const val OTHER = "synthetic-other"
        const val OTHER_GADGET = "MuseGadget0A1B2C"
        const val INFO = """{"action":"get_device_info"}"""

        fun closed(reason: PairingClosedReason) = PairingWindowState.Closed(reason)

        val PAIRED = GadgetRecord(
            Identity("02:00:00:00:00:01"),
            pairing = SavedPairing("p1", "gadget-000001", "at", "rt", "someone", "", "", null, 1, "none"),
        )
    }

    private fun gadgetTest(store: FakeStore = FakeStore(), body: suspend TestScope.(Gadget) -> Unit) = runTest {
        val gadget = Gadget(this, store)
        try {
            body(gadget)
        } finally {
            gadget.scope.cancel()
            runCurrent()
        }
    }

    // The window.

    @Test
    fun `a phone pairs the gadget, and all is as before`() = gadgetTest { gadget ->
        val window = gadget.pairing.open()
        assertEquals(PairingWindowState.Starting, window.state.value)
        advanceTimeBy(100)
        assertEquals(PairingWindowState.Advertising(gadget.bleName, 600_000, false), window.state.value)
        assertEquals(gadget.bleName, gadget.radio.adverts.single().name)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)

        assertTrue(gadget.say(INFO).single().contains(gadget.keeper.record!!.identity.nodeId))
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        gadget.confirm()
        assertEquals(PairingWindowState.Confirmed, window.state.value)

        val check = CompletableDeferred<Boolean>()
        gadget.reachesVm = check::await
        assertEquals(
            listOf("wifi_connecting", "wifi_connected").map(::status), gadget.say(provision(), sealed = true),
        )
        assertEquals(PairingWindowState.Saving, window.state.value)
        assertNull(gadget.keeper.record?.pairing)
        check.complete(true)
        assertEquals(listOf(status("auth_ok")), gadget.answers())
        assertEquals(PairingWindowState.Paired, window.state.value)
        assertEquals("device-access", gadget.keeper.record?.pairing?.accessToken)

        window.close() // Too late: the phone still reads the last status.
        advanceTimeBy(1_400)
        assertFalse(gadget.radio.server.closed)
        advanceTimeBy(200)
        gadget.assertReleased()
        assertEquals(PairingWindowState.Paired, window.state.value)
    }

    @Test
    fun `the window closes at its timeout, also with a phone in it`() = gadgetTest { gadget ->
        val window = gadget.open(30.seconds)
        gadget.say(INFO)
        advanceTimeBy(29_800)
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        advanceTimeBy(200)
        assertEquals(closed(PairingClosedReason.TimedOut), window.state.value)
        assertEquals(listOf<Central>(PHONE), gadget.radio.server.disconnected)
        gadget.assertReleased()
    }

    @Test
    fun `the app closes the window, and can open another`() = gadgetTest { gadget ->
        val window = gadget.open()
        assertEquals(closed(PairingClosedReason.AlreadyOpen), gadget.pairing.open().state.value)
        window.close()
        assertTrue(window.state.value is PairingWindowState.Advertising)
        runCurrent()
        assertEquals(closed(PairingClosedReason.Cancelled), window.state.value)
        gadget.assertReleased()
        assertTrue(gadget.open().state.value is PairingWindowState.Advertising)
    }

    @Test
    fun `the end of the gadget's scope releases everything`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.scope.cancel()
        advanceTimeBy(100)
        assertEquals(closed(PairingClosedReason.Cancelled), window.state.value)
        gadget.assertReleased()
        assertEquals(closed(PairingClosedReason.Cancelled), gadget.open().state.value)
    }

    @Test
    fun `a window closed while the phone is told of its pairing still ends paired`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        val before = gadget.radio.server.notified.size
        // The phone is slow to take the news of it.
        gadget.radio.server.onNotify = { central, _ ->
            if (gadget.keeper.record?.pairing == null) gadget.radio.phone.onNotificationSent(central, true)
            true
        }
        gadget.say(provision(), sealed = true)
        assertTrue(gadget.radio.server.notified.size > before)
        assertEquals("device-access", gadget.keeper.record?.pairing?.accessToken)
        window.close()
        advanceTimeBy(5_000)
        assertEquals(PairingWindowState.Paired, window.state.value)
        gadget.assertReleased()
    }

    @Test
    fun `a paired gadget is paired again only on purpose`() = gadgetTest(FakeStore(PAIRED.encode())) { gadget ->
        assertEquals(closed(PairingClosedReason.AlreadyPaired), gadget.open().state.value)
        assertTrue(gadget.radio.names.isEmpty())
        gadget.open(replace = true)
        gadget.confirm()
        assertEquals("p1", gadget.keeper.record?.pairing?.pairingId)
        gadget.say(provision(), sealed = true)
        assertEquals("device-access", gadget.keeper.record?.pairing?.accessToken)
    }

    @Test
    fun `each problem keeps the window shut and is named`() = gadgetTest { gadget ->
        val missing = PairingProblem.MissingPermissions(listOf("synthetic.permission"))
        val reasons = mapOf(
            missing to PairingClosedReason.PermissionMissing,
            PairingProblem.BluetoothUnsupported to PairingClosedReason.BluetoothUnsupported,
            PairingProblem.BluetoothOff to PairingClosedReason.BluetoothOff,
            PairingProblem.CannotAdvertise to PairingClosedReason.CannotAdvertise,
        )
        for ((problem, reason) in reasons) {
            gadget.radio.problems = listOf(problem)
            assertEquals(listOf(problem), gadget.pairing.check())
            assertEquals(closed(reason), gadget.open().state.value)
        }
        assertTrue(gadget.radio.names.isEmpty() && gadget.radio.servers.isEmpty())
    }

    @Test
    fun `without a readable record there is no window`() {
        for ((error, problem, reason) in listOf(
            Triple(DamagedRecordException(), PairingProblem.StateUnreadable, PairingClosedReason.StateUnreadable),
            Triple(
                java.io.IOException("synthetic-c2"), PairingProblem.StorageUnavailable,
                PairingClosedReason.StorageUnavailable,
            ),
        )) {
            val store = FakeStore().apply { readable = false; readError = { error } }
            gadgetTest(store) { gadget ->
                assertEquals(closed(reason), gadget.open().state.value)
                assertEquals(listOf(problem), gadget.pairing.check())
                assertTrue(gadget.radio.names.isEmpty())
            }
        }
    }

    // Bluetooth.

    @Test
    fun `advertising waits for the service and for the name`() = gadgetTest { gadget ->
        gadget.radio.nameDelay = 6_050
        gadget.radio.addService = { true }
        val window = gadget.open()
        advanceTimeBy(5_000)
        assertTrue(gadget.radio.adverts.isEmpty())
        gadget.radio.phone.onServiceAdded(true)
        gadget.radio.phone.onServiceAdded(false) // Repeated, and wrong by then.
        advanceTimeBy(900)
        assertTrue(gadget.radio.adverts.isEmpty())
        advanceTimeBy(200)
        assertEquals(gadget.bleName, gadget.radio.adverts.single().name)
        assertTrue(window.state.value is PairingWindowState.Advertising)
    }

    @Test
    fun `a server, service or name that Android refuses ends the window`() {
        val faults = listOf<FakeRadio.() -> Unit>(
            { refusesServer = true },
            { addService = { false } },
            { addService = { it.onServiceAdded(false); true } },
            { addService = { true } }, // No answer.
            { nameDelay = Long.MAX_VALUE / 2 },
            { adapterName = null },
        )
        for (fault in faults) gadgetTest { gadget ->
            gadget.radio.fault()
            val window = gadget.open()
            advanceTimeBy(14_000)
            assertEquals(closed(PairingClosedReason.BluetoothFailed), window.state.value)
            assertTrue(gadget.radio.adverts.isEmpty() && gadget.radio.servers.all { it.closed })
        }
    }

    @Test
    fun `advertising is tried anew each second while Bluetooth is busy`() = gadgetTest { gadget ->
        gadget.radio.advertiseAnswers += listOf(4, null, 2)
        val window = gadget.open()
        assertEquals(PairingWindowState.BluetoothBusy(4), window.state.value)
        assertTrue(gadget.radio.openAdverts.isEmpty())
        advanceTimeBy(1_000)
        assertEquals(2, gadget.radio.adverts.size)
        advanceTimeBy(5_000)
        assertEquals(PairingWindowState.BluetoothBusy(-1), window.state.value)
        gadget.radio.adverts[1].onResult(SetupRadio.ADVERTISING) // Late: it was stopped.
        advanceTimeBy(1_000)
        assertEquals(PairingWindowState.BluetoothBusy(2), window.state.value)
        advanceTimeBy(1_000)
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(listOf(gadget.radio.adverts.last()), gadget.radio.openAdverts)
        assertEquals(4, gadget.radio.adverts.size)
    }

    @Test
    fun `Bluetooth turned off ends the window, and the name goes back when it is on`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.radio.turn(false)
        advanceTimeBy(100)
        assertEquals(closed(PairingClosedReason.BluetoothOff), window.state.value)
        assertEquals(gadget.bleName, gadget.radio.adapterName)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        gadget.radio.turn(true)
        advanceTimeBy(100)
        gadget.assertReleased()
    }

    @Test
    fun `a window opened before the name was put back keeps the right one`() = gadgetTest { gadget ->
        gadget.open()
        gadget.radio.turn(false)
        advanceTimeBy(100)
        gadget.radio.on = true // Not yet reported.
        val window = gadget.open()
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        gadget.radio.turn(true)
        advanceTimeBy(100)
        assertEquals(gadget.bleName, gadget.radio.adapterName)
        window.close()
        advanceTimeBy(100)
        gadget.assertReleased()
    }

    @Test
    fun `a permission taken away ends the window`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.radio.denied = true
        gadget.radio.server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(100)
        assertEquals(closed(PairingClosedReason.PermissionMissing), window.state.value)
        assertTrue(gadget.radio.openAdverts.isEmpty() && gadget.radio.server.closed)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        assertFalse(gadget.logged.any { "synthetic" in it })
    }

    @Test
    fun `the name is put back after the process died`() {
        val ours = PAIRED.identity.bleName
        gadgetTest(FakeStore(PAIRED.copy(adapterName = "Kitchen tablet").encode())) { gadget ->
            gadget.radio.adapterName = ours
            gadget.pairing.restoreName()
            advanceTimeBy(100)
            gadget.assertReleased()
        }
        gadgetTest(FakeStore(PAIRED.copy(adapterName = "Kitchen tablet").encode())) { gadget ->
            gadget.radio.adapterName = "Renamed since"
            gadget.pairing.restoreName()
            advanceTimeBy(100)
            assertTrue(gadget.radio.names.isEmpty())
            gadget.assertReleased("Renamed since")
        }
        gadgetTest(FakeStore(PAIRED.copy(adapterName = "Kitchen tablet").encode())) { gadget ->
            gadget.radio.adapterName = ours
            gadget.open(replace = true).close()
            advanceTimeBy(100)
            gadget.assertReleased()
        }
    }

    @Test
    fun `no name is changed that could not be put back`() = gadgetTest { gadget ->
        gadget.keeper.load()
        gadget.store.faults[gadget.store.writes + 1] = FakeStore.Fault.BEFORE
        assertEquals(closed(PairingClosedReason.StorageUnavailable), gadget.open().state.value)
        assertTrue(gadget.radio.names.isEmpty())
    }

    @Test
    fun `a phone can pair the gadget again though its pairing ended while the window was open`() =
        gadgetTest(FakeStore(PAIRED.encode())) { gadget ->
            val window = gadget.open(replace = true)
            gadget.confirm()
            gadget.keeper.endPairing("p1")
            assertEquals(status("auth_ok"), gadget.say(provision(), sealed = true).last())
            assertEquals(PairingWindowState.Paired, window.state.value)
            assertEquals("device-access", gadget.keeper.record?.pairing?.accessToken)
        }

    @Test
    fun `a reset ends the window first, and the next has the new identity`() = gadgetTest { gadget ->
        val window = gadget.open()
        val before = gadget.bleName
        gadget.confirm()
        gadget.radio.nameDelay = 1_000
        val reset = async { gadget.pairing.reset() }
        runCurrent()
        assertFalse("it waits for the window", reset.isCompleted)
        assertEquals("nothing is erased before that", before, gadget.bleName)
        advanceTimeBy(3_000)
        assertTrue(reset.await())
        assertEquals(closed(PairingClosedReason.Cancelled), window.state.value)
        gadget.assertReleased()
        gadget.radio.nameDelay = 0
        gadget.open()
        assertNotEquals(before, gadget.bleName)
        assertEquals(gadget.bleName, gadget.radio.openAdverts.single().name)
    }

    @Test
    fun `a window opened the moment a reset has closed another one has the new identity`() = gadgetTest { gadget ->
        val window = gadget.open()
        val before = gadget.bleName
        var next: PairingWindow? = null
        val watching = launch(Dispatchers.Unconfined) {
            window.state.first { it is PairingWindowState.Closed }
            next = gadget.pairing.open()
        }
        assertTrue(gadget.pairing.reset())
        watching.join()
        advanceTimeBy(5_000)
        assertNotEquals(before, gadget.bleName)
        assertEquals(PairingWindowState.Advertising(gadget.bleName, 600_100, false), next!!.state.value)
        assertEquals(gadget.bleName, gadget.radio.openAdverts.single().name)
    }

    @Test
    fun `the device's name comes back after a reset without Bluetooth, and a restart`() {
        val store = FakeStore()
        var left = ""
        gadgetTest(store) { gadget ->
            gadget.open()
            left = gadget.bleName
            gadget.radio.turn(on = false)
            advanceTimeBy(5_000)
            assertTrue(gadget.pairing.reset())
            assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        }
        gadgetTest(store) { gadget ->
            gadget.radio.adapterName = left
            gadget.pairing.restoreName()
            advanceTimeBy(100)
            assertNotEquals(left, gadget.bleName)
            gadget.assertReleased()
            assertNull(gadget.keeper.record!!.gadgetName)
        }
    }

    @Test
    fun `a reset during the window does not lose the name`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.keeper.reset()
        window.close()
        advanceTimeBy(100)
        gadget.assertReleased()
    }

    // The setup service.

    @Test
    fun `the first device that writes is the phone`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        server.events.onConnected(OTHER)
        server.events.onMtu(OTHER, 100)
        server.events.onDisconnected(OTHER)
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(AttStatus.SUCCESS, server.write(PHONE, byteArrayOf(1, 0), GattTarget.CCCD))
        gadget.say(gadget.phone.hello())
        assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(OTHER, INFO.toByteArray()))
        assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(OTHER, byteArrayOf(1, 0), GattTarget.CCCD))
        server.events.onDisconnected(OTHER)
        gadget.say(INFO)
        assertEquals(setOf<Central>(PHONE), server.notified.map { it.first }.toSet())
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        assertEquals(0, server.read(OTHER).value!!.size)
        assertArrayEquals(byteArrayOf(1, 0), server.read(PHONE, GattTarget.CCCD).value)
        assertArrayEquals(byteArrayOf(0, 0), server.read(OTHER, GattTarget.CCCD).value)

        server.events.onDisconnected(PHONE)
        server.events.onDisconnected(PHONE)
        runCurrent()
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(1, gadget.radio.openAdverts.size)
        assertEquals(1, gadget.say(INFO, who = OTHER).size)
    }

    @Test
    fun `a phone whose end was not reported does not block the next`() = gadgetTest { gadget ->
        gadget.open()
        gadget.confirm()
        gadget.radio.server.gone += PHONE
        assertEquals(1, gadget.say(INFO, who = OTHER).size)
        // In plaintext, so this is a new session.
        assertEquals(listOf("error_encryption_required"), gadget.say("""{"action":"wifi_scan"}""", who = OTHER))
    }

    @Test
    fun `packets fit the MTU known before the phone wrote`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        fun sizes(): Int = server.notified.size.let { before ->
            gadget.say(INFO)
            server.notified.drop(before).maxOf { it.second.size }
        }
        server.events.onConnected(PHONE)
        assertEquals(20, sizes())
        server.events.onMtu(PHONE, 100)
        assertEquals(97, sizes())
        server.events.onDisconnected(PHONE)
        server.events.onConnected(PHONE)
        assertEquals(20, sizes())
        server.events.onDisconnected(PHONE)
        server.events.onMtu(PHONE, 517)
        assertEquals(160, sizes())
        server.events.onConnected(PHONE) // The end of the connection before was not reported.
        assertEquals(20, sizes())
    }

    @Test
    fun `an error status goes out whole, and can be read whole`() = gadgetTest { gadget ->
        gadget.open()
        val status = "error_pairing_invalid_hello"
        assertEquals(listOf(status), gadget.say("""{"action":"pairing_client_hello"}"""))
        val server = gadget.radio.server
        assertEquals(status, String(server.notified.single().second))
        assertEquals(status, String(server.read(PHONE).value!!))
        assertEquals(status.drop(22), String(server.read(PHONE, offset = 22).value!!))
        assertEquals(0, server.read(PHONE, offset = 27).value!!.size)
        assertEquals(AttStatus.INVALID_OFFSET, server.read(PHONE, offset = 28).status)
        assertEquals(AttStatus.READ_NOT_PERMITTED, server.read(PHONE, GattTarget.RX).status)
        server.events.onDisconnected(PHONE)
        server.write(OTHER, byteArrayOf(1, 0), GattTarget.CCCD)
        assertEquals(0, server.read(OTHER).value!!.size)
    }

    @Test
    fun `prepared writes are joined in order`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        var id = 1_000
        fun prepare(value: ByteArray, offset: Int) = server.write(PHONE, value, prepared = true, offset = offset)
        fun execute(who: Central = PHONE, yes: Boolean = true): Int {
            val before = server.notified.size
            server.events.onExecuteWrite(who, ++id, yes)
            runCurrent()
            assertEquals(AttStatus.SUCCESS, server.responses.single { it.requestId == id }.status)
            return server.notified.size - before
        }
        val message = INFO.toByteArray()
        assertEquals(AttStatus.SUCCESS, prepare(message.copyOf(18), 0))
        assertEquals(AttStatus.INVALID_OFFSET, prepare(message.copyOf(18), 0))
        assertEquals(AttStatus.SUCCESS, prepare(message.copyOfRange(18, message.size), 18))
        assertEquals(0, execute(OTHER))
        assertTrue(execute() > 0)
        assertEquals(0, execute())

        prepare(message, 0)
        assertEquals(0, execute(yes = false))
        assertEquals(AttStatus.SUCCESS, prepare(ByteArray(512), 0))
        assertEquals(AttStatus.INVALID_LENGTH, prepare(ByteArray(1), 512))
        server.events.onDisconnected(PHONE)
        assertEquals(AttStatus.SUCCESS, prepare(message, 0))
        assertTrue(execute() > 0)
        assertNull(server.write(PHONE, message, needsResponse = false))
    }

    @Test
    fun `one notification at a time`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        server.onNotify = { _, _ -> true }
        server.write(PHONE, INFO.toByteArray())
        for (sent in 1..5) {
            advanceTimeBy(1_000)
            assertEquals(sent, server.notified.size)
            server.events.onNotificationSent(OTHER, true)
            runCurrent()
            assertEquals(sent, server.notified.size)
            server.events.onNotificationSent(PHONE, true)
            server.events.onNotificationSent(PHONE, true) // Before the next is out, so it counts for nothing.
        }
    }

    @Test
    fun `a notification without an answer, or that fails, ends the connection`() {
        for ((answer, wait) in listOf(null to 10_000L, false to 0L)) gadgetTest { gadget ->
            val window = gadget.open()
            val server = gadget.radio.server
            server.onNotify = { central, _ -> answer?.let { server.events.onNotificationSent(central, it) }; true }
            server.write(PHONE, INFO.toByteArray())
            advanceTimeBy(maxOf(wait - 1, 1))
            assertEquals(if (answer == null) 0 else 1, server.disconnected.size)
            advanceTimeBy(2)
            assertEquals(1, server.notified.size)
            assertEquals(listOf<Central>(PHONE), server.disconnected)
            assertTrue(window.state.value is PairingWindowState.Advertising)
        }
    }

    @Test
    fun `a notification that Android refuses is tried again, and not for ever`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        val auto = server.onNotify
        var refusals = 3
        server.onNotify = { central, value -> if (refusals-- > 0) false else auto(central, value) }
        server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(1_000)
        val packets = server.notified.drop(3).map { it.second }
        val assembler = ChunkAssembler()
        assertTrue(packets.mapNotNull(assembler::feed).single().isNotEmpty())
        assertTrue(server.disconnected.isEmpty())
        server.onNotify = { _, _ -> false }
        server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(1_000)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
    }

    @Test
    fun `a phone that leaves in the middle of a message frees the way for the next`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        val auto = server.onNotify
        server.onNotify = { _, _ -> true }
        server.write(PHONE, INFO.toByteArray())
        runCurrent()
        server.events.onDisconnected(PHONE)
        server.onNotify = auto
        assertEquals(1, gadget.say(INFO).size)
        assertEquals(0, server.disconnected.size)
    }

    @Test
    fun `the gadget ends the connection while a send waits`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        server.onNotify = { _, _ -> true }
        // More than the controller keeps while the first answer is stuck.
        repeat(600) { server.write(PHONE, INFO.toByteArray()) }
        runCurrent()
        assertEquals(1, server.notified.size)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
    }

    @Test
    fun `a delayed disconnect does not hit the next phone`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        gadget.reachesVm = { false }
        gadget.confirm()
        assertTrue(gadget.say(provision(), sealed = true).last().contains("auth_failed"))
        assertTrue(server.disconnected.isEmpty())
        server.events.onDisconnected(PHONE)
        gadget.say(INFO)
        advanceTimeBy(1_000)
        assertTrue(server.disconnected.isEmpty())
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)

        gadget.confirm()
        gadget.say(provision(), sealed = true)
        advanceTimeBy(499)
        assertTrue(server.disconnected.isEmpty())
        advanceTimeBy(2)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
        assertNull(gadget.keeper.record?.pairing)
    }

    @Test
    fun `a disconnect that is never reported counts after a while`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        server.reportsDisconnects = false
        server.onNotify = { _, _ -> false }
        server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(5_000)
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        advanceTimeBy(1_000)
        assertTrue(window.state.value is PairingWindowState.Advertising)
    }

    @Test
    fun `events after the end do nothing`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        window.close()
        runCurrent()
        assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(PHONE, INFO.toByteArray()))
        server.events.onDisconnected(PHONE)
        server.events.onNotificationSent(PHONE, true)
        advanceTimeBy(1_000)
        assertTrue(server.notified.isEmpty())
        assertEquals(closed(PairingClosedReason.Cancelled), window.state.value)
    }

    @Test
    fun `a phone that goes offline in setup can try again`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        gadget.online = false
        assertTrue(gadget.say(provision(), sealed = true).last().contains("wifi_failed"))
        assertEquals(PairingWindowState.Confirmed, window.state.value)
        gadget.online = true
        gadget.reachesVm = { awaitCancellation() }
        gadget.say(provision(), sealed = true)
        assertEquals(PairingWindowState.Saving, window.state.value)
        gadget.radio.phone.onDisconnected(PHONE)
        runCurrent()
        assertTrue(window.state.value is PairingWindowState.Advertising)
    }

    // Why a phone did not get through.

    /** What the window told, in order: each state's name, with the failure at that moment if there was one. */
    private fun Gadget.history(window: PairingWindow): List<String> {
        val told = mutableListOf<String>()
        CoroutineScope(scope.coroutineContext + Dispatchers.Unconfined).launch {
            window.state.collect { state ->
                told += listOfNotNull(state::class.simpleName, window.lastFailure.value).joinToString(" ")
            }
        }
        return told
    }

    private val client = """{"action":"pairing_client_finished"}"""

    @Test
    fun `the window tells why the last phone did not get through, before it is as it was`() {
        fun Gadget.leaves() = radio.phone.onDisconnected(PHONE)
        val cases = mapOf<String, Pair<PairingFailure?, suspend TestScope.(Gadget) -> Unit>>(
            "it only looked" to (null to { it.say(INFO); it.leaves() }),
            "it only looked, for too long" to (null to { it.say(INFO); advanceTimeBy(31_000) }),
            "an old app" to (PairingFailure.NotUnderstood to {
                it.say("""{"action":"pairing_client_hello","version":4}"""); it.leaves()
            }),
            "the person said no" to (PairingFailure.NotConfirmed to { it.say(it.phone.hello()); it.leaves() }),
            "nobody answered" to (PairingFailure.NotConfirmed to { it.say(it.phone.hello()); advanceTimeBy(121_000) }),
            "confirmed too late" to (PairingFailure.NotConfirmed to {
                it.say(it.phone.hello())
                advanceTimeBy(61_000)
                it.say(client, sealed = true)
                assertTrue(it.logged.any { line -> Pairing.ERROR_DECRYPT in line })
                advanceTimeBy(1_000)
            }),
            "it left after that" to (PairingFailure.PhoneLeft to { it.confirm(); it.leaves() }),
            "it did nothing after that" to (PairingFailure.TimedOut to { it.confirm(); advanceTimeBy(241_000) }),
            "its session ended before it went on" to (PairingFailure.TimedOut to {
                it.confirm()
                advanceTimeBy(121_000)
                it.say(provision(), sealed = true)
                advanceTimeBy(1_000)
            }),
            "it left during the check" to (PairingFailure.PhoneLeft to {
                it.reachesVm = { awaitCancellation() }
                it.confirm(); it.say(provision(), sealed = true); it.leaves()
            }),
            "the check took too long" to (PairingFailure.TimedOut to {
                val check = CompletableDeferred<Boolean>()
                it.reachesVm = check::await
                it.confirm(); it.say(provision(), sealed = true); advanceTimeBy(121_000)
                check.complete(true)
                advanceTimeBy(1_000)
            }),
            "damaged" to (PairingFailure.NotUnderstood to {
                it.confirm(); it.say("""{"action":"pairing_encrypted"}"""); advanceTimeBy(1_000)
            }),
            "no tokens" to (PairingFailure.NotUnderstood to {
                it.confirm(); it.say(provision("access_token" to ""), sealed = true); it.leaves()
            }),
            "a strange server" to (PairingFailure.NotUnderstood to {
                it.confirm(); it.say(provision("api_url" to "https://evil.example"), sealed = true); it.leaves()
            }),
            "offline" to (PairingFailure.NoNetwork to {
                it.online = false
                it.confirm(); it.say(provision(), sealed = true); it.leaves()
            }),
            "refused" to (PairingFailure.AccessRefused to {
                it.reachesVm = { false }
                it.confirm(); it.say(provision(), sealed = true); advanceTimeBy(1_000)
            }),
            "a check that throws" to (PairingFailure.MuseUnreachable to {
                it.reachesVm = { throw IOException("synthetic") }
                it.confirm(); it.say(provision(), sealed = true); advanceTimeBy(1_000)
            }),
            "a full disk" to (PairingFailure.NotSaved to {
                val writes = it.store.writes
                for (write in 1..4) it.store.faults[writes + write] = FakeStore.Fault.BEFORE
                it.confirm(); it.say(provision(), sealed = true); advanceTimeBy(1_000)
            }),
        )
        for ((name, case) in cases) gadgetTest { gadget ->
            val window = gadget.open()
            val told = gadget.history(window)
            case.second(this, gadget)
            runCurrent()
            assertEquals(name, listOfNotNull("Advertising", case.first).joinToString(" "), told.last())
            assertEquals(name, case.first, window.lastFailure.value)
            window.close()
            runCurrent()
            assertEquals("$name, and closed", case.first, window.lastFailure.value)
        }
    }

    @Test
    fun `a failure is forgotten when a phone begins anew`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.online = false
        gadget.confirm()
        gadget.say(provision(), sealed = true)
        assertEquals(PairingFailure.NoNetwork, window.lastFailure.value)
        gadget.online = true
        gadget.reachesVm = { assertNull("on the same connection", window.lastFailure.value); false }
        gadget.say(provision(), sealed = true)
        assertEquals(PairingFailure.AccessRefused, window.lastFailure.value)
        advanceTimeBy(1_000)

        gadget.say(INFO)
        assertEquals("a device that only looks says nothing", PairingFailure.AccessRefused, window.lastFailure.value)
        gadget.reachesVm = { true }
        gadget.confirm()
        assertNull(window.lastFailure.value)
        gadget.say(provision(), sealed = true)
        assertEquals(PairingWindowState.Paired, window.state.value)
        advanceTimeBy(3_000)
        assertNull(window.lastFailure.value)
    }

    @Test
    fun `once a phone has paired the gadget there is no failure, whatever phones do until Bluetooth stops`() {
        val badHello = """{"action":"pairing_client_hello","version":4}"""
        fun Gadget.leaves() = radio.phone.onDisconnected(PHONE)
        val ends = mapOf<String, suspend TestScope.(Gadget) -> Unit>(
            "it leaves" to { it.leaves() },
            "it leaves later" to { advanceTimeBy(1_000); it.leaves() },
            "it begins anew and leaves" to { it.say(it.phone.hello()); it.leaves() },
            "it sends a bad hello" to { it.say(badHello) },
            "it sends something damaged" to { it.say("""{"action":"pairing_encrypted"}""") },
            "another sends a bad hello" to { it.leaves(); runCurrent(); it.say(badHello, who = OTHER) },
            "another leaves unconfirmed" to {
                it.leaves()
                runCurrent()
                it.say(it.phone.hello(), who = OTHER)
                it.radio.phone.onDisconnected(OTHER)
            },
        )
        for ((name, end) in ends) gadgetTest { gadget ->
            val window = gadget.open()
            gadget.confirm()
            gadget.say(provision(), sealed = true)
            assertEquals(name, PairingWindowState.Paired, window.state.value)
            val failures = mutableListOf<PairingFailure?>()
            CoroutineScope(gadget.scope.coroutineContext + Dispatchers.Unconfined).launch {
                window.lastFailure.collect { failures += it }
            }
            end(gadget)
            advanceTimeBy(3_000)
            assertEquals(name, PairingWindowState.Paired, window.state.value)
            assertEquals(name, listOf<PairingFailure?>(null), failures)
            gadget.assertReleased()
        }
    }

    @Test
    fun `a phone that leaves while its pairing is saved has paired the gadget`() = gadgetTest { gadget ->
        val window = gadget.open()
        val told = gadget.history(window)
        gadget.confirm()
        gadget.reachesVm = { gadget.io.hangs = true; true }
        gadget.say(provision(), sealed = true)
        gadget.radio.phone.onDisconnected(PHONE)
        runCurrent()
        assertEquals("nobody knows yet", PairingFailure.PhoneLeft, window.lastFailure.value)
        gadget.io.hangs = false
        runCurrent()
        assertEquals("Paired", told.last())
        advanceTimeBy(3_000)
        assertNull(window.lastFailure.value)
    }

    @Test
    fun `a check for a session that the phone has given up says nothing about its next`() = gadgetTest { gadget ->
        val window = gadget.open()
        val check = CompletableDeferred<Boolean>()
        gadget.reachesVm = check::await
        gadget.confirm()
        gadget.say(provision(), sealed = true)
        gadget.say(gadget.phone.hello())
        check.complete(false)
        runCurrent()
        assertNull(window.lastFailure.value)
    }

    @Test
    fun `a phone that is sent away because the window ends has not failed`() {
        val ends = mapOf<String, suspend TestScope.(Gadget, PairingWindow) -> Unit>(
            "closed" to { _, window -> window.close() },
            "in time" to { _, _ -> advanceTimeBy(20_000) },
            "stopped" to { gadget, _ -> gadget.pairing.close() },
            "Bluetooth off" to { gadget, _ -> gadget.radio.turn(false) },
        )
        for ((name, end) in ends) gadgetTest { gadget ->
            val window = gadget.open(timeout = 15.seconds)
            gadget.confirm()
            end(gadget, window)
            advanceTimeBy(1_000)
            assertTrue(name, window.state.value is PairingWindowState.Closed)
            assertNull(name, window.lastFailure.value)
        }
    }

    @Test
    fun `the window can be had again, open or ended`() = gadgetTest { gadget ->
        assertNull(gadget.pairing.window.value)
        val window = gadget.open()
        assertSame(window, gadget.pairing.window.value)
        val refused = gadget.pairing.open()
        assertEquals(closed(PairingClosedReason.AlreadyOpen), refused.state.value)
        assertSame("one that never opened takes no place", window, gadget.pairing.window.value)
        gadget.pairing.window.value!!.close()
        advanceTimeBy(1_000)
        assertEquals(closed(PairingClosedReason.Cancelled), gadget.pairing.window.value!!.state.value)
        assertNotSame(window, gadget.open())
        assertNotSame(window, gadget.pairing.window.value)
    }

    // The name.

    @Test
    fun `a window that ends before its rename shows does not leave the gadget's name`() = gadgetTest { gadget ->
        gadget.radio.nameDelay = 5_000 // Longer than a window waits for it.
        val window = gadget.open()
        advanceTimeBy(3_000)
        assertEquals(closed(PairingClosedReason.BluetoothFailed), window.state.value)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        assertEquals(listOf(gadget.bleName, "Kitchen tablet"), gadget.radio.names.take(2))
        advanceTimeBy(2_000)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        advanceTimeBy(120_000)
        gadget.assertReleased()
    }

    @Test
    fun `nor does the next window, although the name was back for certain before it`() = gadgetTest { gadget ->
        gadget.radio.nameDelay = 5_000
        repeat(2) {
            gadget.open()
            advanceTimeBy(300_000)
            gadget.assertReleased()
        }
        assertEquals(2, gadget.radio.names.count { it == gadget.bleName })
    }

    @Test
    fun `a name that a person gives during the window stays`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.radio.adapterName = "Renamed since"
        window.close()
        advanceTimeBy(100)
        gadget.assertReleased("Renamed since")
    }

    @Test
    fun `a window that is refused does not end the restoring of the name`() {
        val left = PAIRED.copy(adapterName = "Kitchen tablet").encode()
        val openAgain = listOf<(Gadget) -> Unit>(
            { it.pairing.restoreName(); it.pairing.open() },
            { it.pairing.open(); it.pairing.restoreName() },
        )
        for (open in openAgain) gadgetTest(FakeStore(left)) { gadget ->
            gadget.radio.adapterName = PAIRED.identity.bleName
            open(gadget)
            advanceTimeBy(100)
            gadget.assertReleased()
        }
        gadgetTest { gadget ->
            gadget.open()
            gadget.radio.turn(false)
            advanceTimeBy(100)
            assertEquals(closed(PairingClosedReason.BluetoothOff), gadget.open().state.value)
            gadget.radio.turn(true)
            advanceTimeBy(100)
            gadget.assertReleased()
        }
    }

    @Test
    fun `restoring the name leaves an open window alone`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.pairing.restoreName()
        advanceTimeBy(100)
        assertEquals(gadget.bleName, gadget.radio.adapterName)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        window.close()
        advanceTimeBy(100)
        gadget.assertReleased()
    }

    @Test
    fun `a refused restore is tried again, less and less often`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.radio.on = false // Not reported.
        window.close()
        advanceTimeBy(100)
        gadget.radio.names.clear()
        gadget.radio.countRefused = true
        advanceTimeBy(3_600_000)
        assertTrue("${gadget.radio.names.size}", gadget.radio.names.size in 10..25)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        gadget.radio.on = true
        advanceTimeBy(300_000)
        gadget.assertReleased()
    }

    @Test
    fun `another gadget's name is never taken for the device's own`() = gadgetTest { gadget ->
        gadget.radio.adapterName = OTHER_GADGET
        val window = gadget.open()
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertNull(gadget.adapterNameSaved)
        window.close()
        advanceTimeBy(100)
        // For the other gadget, which knows the original.
        gadget.assertReleased(OTHER_GADGET)

        // Nor when it could not be put back at once.
        gadget.open()
        gadget.radio.turn(false)
        advanceTimeBy(100)
        gadget.radio.on = true
        gadget.open()
        assertEquals(gadget.bleName, gadget.radio.adapterName)
        assertNull(gadget.adapterNameSaved)
    }

    @Test
    fun `the name goes back once another gadget's window has ended`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.radio.adapterName = OTHER_GADGET
        window.close()
        advanceTimeBy(60_000)
        assertEquals(OTHER_GADGET, gadget.radio.adapterName)
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        val next = gadget.open()
        assertEquals("Kitchen tablet", gadget.adapterNameSaved)
        gadget.radio.adapterName = OTHER_GADGET
        next.close()
        advanceTimeBy(10_000)
        gadget.radio.adapterName = gadget.bleName // As the other one found it.
        advanceTimeBy(300_000)
        gadget.assertReleased()
    }

    @Test
    fun `the name of a gadget whose process died goes after half an hour without a change`() {
        val left = PAIRED.copy(adapterName = "Kitchen tablet").encode()
        val third = "MuseGadget3D4E5F"
        // Seen from the end of its own window, or by a later process.
        for (restarted in listOf(false, true)) gadgetTest(if (restarted) FakeStore(left) else FakeStore()) { gadget ->
            if (restarted) {
                gadget.radio.adapterName = OTHER_GADGET
                gadget.pairing.restoreName()
            } else {
                val window = gadget.open()
                gadget.radio.adapterName = OTHER_GADGET
                window.close()
            }
            advanceTimeBy(20 * 60_000)
            gadget.radio.adapterName = third // A new window, with its own time.
            gadget.radio.names.clear()
            advanceTimeBy(30 * 60_000)
            assertEquals(third, gadget.radio.adapterName)
            assertEquals("Kitchen tablet", gadget.adapterNameSaved)
            assertTrue(gadget.radio.names.isEmpty())
            advanceTimeBy(10 * 60_000)
            gadget.assertReleased()
            assertEquals(listOf("Kitchen tablet"), gadget.radio.names)
        }
    }

    @Test
    fun `the half hour does not go on over a window of its own`() = gadgetTest { gadget ->
        gadget.open().close()
        gadget.radio.adapterName = OTHER_GADGET
        advanceTimeBy(25 * 60_000)
        val window = gadget.open()
        advanceTimeBy(9 * 60_000)
        gadget.radio.adapterName = OTHER_GADGET
        window.close()
        advanceTimeBy(20 * 60_000)
        assertEquals(OTHER_GADGET, gadget.radio.adapterName)
        advanceTimeBy(20 * 60_000)
        gadget.assertReleased()
    }

    // Calls that hang.

    @Test
    fun `a window ends in time while a call to Bluetooth hangs`() = gadgetTest { gadget ->
        val window = gadget.open(30.seconds)
        gadget.bluetooth.hangs = true
        gadget.radio.server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(30_000 + RadioCalls.CALL_TIMEOUT_MS)
        assertEquals(closed(PairingClosedReason.TimedOut), window.state.value)
        assertFalse(gadget.radio.server.closed)
        gadget.bluetooth.hangs = false
        advanceTimeBy(300_000)
        gadget.assertReleased()
    }

    @Test
    fun `a window closes in time when Bluetooth starts to hang then`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.bluetooth.hangs = true
        window.close()
        advanceTimeBy(RadioCalls.CALL_TIMEOUT_MS + 1)
        assertEquals(closed(PairingClosedReason.Cancelled), window.state.value)
        gadget.bluetooth.hangs = false
        advanceTimeBy(300_000)
        gadget.assertReleased()
    }

    @Test
    fun `a server that opens too late is closed`() = gadgetTest { gadget ->
        // Time passes, and all other work goes on, inside the call.
        gadget.radio.beforeServer = {
            gadget.bluetooth.hangs = true
            advanceTimeBy(30_000)
        }
        val window = gadget.open()
        assertEquals(closed(PairingClosedReason.BluetoothFailed), window.state.value)
        assertEquals(1, gadget.radio.servers.size)
        gadget.bluetooth.hangs = false
        advanceTimeBy(300_000)
        gadget.assertReleased()
    }

    // The end of advertising.

    @Test
    fun `advertising starts anew each time a device leaves`() = gadgetTest { gadget ->
        val window = gadget.open()
        advanceTimeBy(5_000)
        val events = gadget.radio.phone
        for (count in 2..4) {
            gadget.say(INFO)
            events.onDisconnected(OTHER) // Not while a phone is there.
            runCurrent()
            assertEquals(count - 1, gadget.radio.adverts.size)
            events.onDisconnected(PHONE)
            runCurrent()
            assertEquals(count, gadget.radio.adverts.size)
            assertEquals(listOf(gadget.radio.adverts.last()), gadget.radio.openAdverts)
            assertTrue(window.state.value is PairingWindowState.Advertising)
            advanceTimeBy(5_000)
        }
        // Without a write too, and not more than once a second.
        repeat(20) {
            events.onDisconnected(OTHER)
            advanceTimeBy(100)
        }
        assertTrue(gadget.radio.adverts.size in 6..7)
    }

    @Test
    fun `a phone that leaves while Bluetooth is busy changes nothing about the retries`() = gadgetTest { gadget ->
        val window = gadget.open()
        advanceTimeBy(5_000)
        gadget.radio.advertiseAnswers += listOf(4, 4)
        gadget.say(INFO)
        gadget.radio.phone.onDisconnected(PHONE)
        runCurrent()
        assertEquals(PairingWindowState.BluetoothBusy(4), window.state.value)
        gadget.radio.phone.onDisconnected(OTHER)
        runCurrent()
        assertEquals(2, gadget.radio.adverts.size)
        advanceTimeBy(10_000)
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(4, gadget.radio.adverts.size)
    }

    @Test
    fun `an error that no retry can change ends the window`() {
        for ((code, reason) in listOf(
            5 to PairingClosedReason.CannotAdvertise, 1 to PairingClosedReason.BluetoothFailed,
        )) gadgetTest { gadget ->
            gadget.radio.advertiseAnswers += code
            assertEquals(closed(reason), gadget.open().state.value)
            assertEquals(1, gadget.radio.adverts.size)
            gadget.assertReleased()
        }
    }

    // One phone, and others.

    @Test
    fun `a phone without a session makes way for the next`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        server.reportsDisconnects = false
        server.write(OTHER, byteArrayOf(1, 0), GattTarget.CCCD)
        assertEquals(1, gadget.say(INFO).size)
        assertEquals(listOf<Central>(OTHER), server.disconnected)
        // Its connection takes a moment to end, and it may not take the place back in that time.
        assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(OTHER, INFO.toByteArray()))
        gadget.confirm()
        server.events.onDisconnected(OTHER)
        runCurrent()
        assertEquals(PairingWindowState.Confirmed, window.state.value)
        assertEquals(listOf<Central>(OTHER), server.disconnected)
        advanceTimeBy(40_000)
        assertFalse(gadget.logged.any { "too long" in it })
    }

    @Test
    fun `a connection is ended once, for however many reasons`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        server.reportsDisconnects = false
        gadget.say(INFO)
        advanceTimeBy(29_800)
        server.onNotify = { _, _ -> false }
        server.write(PHONE, INFO.toByteArray())
        advanceTimeBy(2_000)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
    }

    @Test
    fun `a phone with a session stays, and others are disconnected`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        server.reportsDisconnects = false
        gadget.say(gadget.phone.hello())
        repeat(3) { assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(OTHER, INFO.toByteArray())) }
        runCurrent()
        assertEquals(listOf<Central>(OTHER), server.disconnected)
        server.events.onDisconnected(OTHER)
        server.events.onConnected(OTHER)
        server.write(OTHER, INFO.toByteArray(), needsResponse = false)
        runCurrent()
        assertEquals(listOf<Central>(OTHER, OTHER), server.disconnected)
        assertTrue(gadget.say("""{"action":"pairing_client_finished"}""", sealed = true).single().contains("confirmed"))
    }

    @Test
    fun `a phone that makes no progress is disconnected`() {
        val steps = listOf<Pair<Long, (Gadget) -> Unit>>(
            30_000L to { it.say(INFO) },
            120_000L to { it.say(it.phone.hello()) },
            240_000L to { it.confirm() },
        )
        for ((limit, step) in steps) gadgetTest { gadget ->
            val window = gadget.open()
            step(gadget)
            advanceTimeBy(limit - 1)
            gadget.say(INFO) // Talk is not progress.
            assertTrue(gadget.radio.server.disconnected.isEmpty())
            advanceTimeBy(2)
            assertEquals(listOf<Central>(PHONE), gadget.radio.server.disconnected)
            assertTrue(window.state.value is PairingWindowState.Advertising)
        }
    }

    @Test
    fun `a phone that took too long once keeps out no other, even after its hello`() {
        for (confirmed in listOf(false, true)) gadgetTest { gadget ->
            val window = gadget.open()
            val server = gadget.radio.server
            gadget.say(gadget.phone.hello())
            advanceTimeBy(120_001)
            assertEquals(listOf<Central>(PHONE), server.disconnected)
            if (confirmed) gadget.confirm() else gadget.say(gadget.phone.hello())

            assertEquals(1, gadget.say(INFO, who = OTHER).size)
            assertEquals(listOf<Central>(PHONE, PHONE), server.disconnected)
            assertEquals(PairingWindowState.PhoneConnected, window.state.value)
            // It comes back at once, but the place is taken, also before the hello of the other.
            assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(PHONE, INFO.toByteArray()))
            gadget.say(gadget.phone.hello(), who = OTHER)
            assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write("synthetic-third", INFO.toByteArray()))
            advanceTimeBy(119_000)
            assertEquals(1, server.disconnected.count { it == PHONE || it == OTHER } - 2)
        }
    }

    @Test
    fun `a phone that took too long once is let finish when it has sent its tokens`() = gadgetTest { gadget ->
        gadget.open()
        gadget.say(INFO)
        advanceTimeBy(30_001)
        gadget.confirm()
        val check = CompletableDeferred<Boolean>()
        gadget.reachesVm = check::await
        gadget.say(provision(), sealed = true)
        assertEquals(AttStatus.WRITE_NOT_PERMITTED, gadget.radio.server.write(OTHER, INFO.toByteArray()))
        check.complete(true)
        assertEquals(listOf(status("auth_ok")), gadget.answers())
    }

    @Test
    fun `a phone with a session makes way while its connection is being ended`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        server.reportsDisconnects = false
        gadget.confirm()
        val auto = server.onNotify
        server.onNotify = { _, _ -> false }
        gadget.say(INFO)
        advanceTimeBy(1_000)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
        server.onNotify = auto
        assertEquals(1, gadget.say(INFO, who = OTHER).size)
    }

    @Test
    fun `a confirmed phone that starts its session again is still shown as confirmed`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        gadget.say(gadget.phone.hello())
        assertEquals(PairingWindowState.Confirmed, window.state.value)
    }

    @Test
    fun `each step has its own time`() = gadgetTest { gadget ->
        gadget.open()
        gadget.say(INFO)
        advanceTimeBy(29_000)
        gadget.say(gadget.phone.hello())
        advanceTimeBy(55_000)
        gadget.say(gadget.phone.hello()) // The app starts again, and the person confirms only now.
        advanceTimeBy(55_000)
        assertTrue(gadget.say("""{"action":"pairing_client_finished"}""", sealed = true).single().contains("confirmed"))
        advanceTimeBy(100_000)
        gadget.say(provision(), sealed = true)
        assertEquals("device-access", gadget.keeper.record?.pairing?.accessToken)
        assertTrue(gadget.radio.server.disconnected.isEmpty())
    }

    @Test
    fun `a phone that comes back after an unreported end starts anew`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        gadget.confirm()
        server.write(PHONE, byteArrayOf(1, 0), GattTarget.CCCD)
        server.events.onConnected(PHONE)
        runCurrent()
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(listOf("error_encryption_required"), gadget.say("""{"action":"wifi_scan"}"""))
        assertArrayEquals(byteArrayOf(0, 0), server.read(PHONE, GattTarget.CCCD).value)
    }

    @Test
    fun `Android's own connect in a disconnect is not a new connection`() = gadgetTest { gadget ->
        val window = gadget.open(30.seconds + 200.seconds)
        val server = gadget.radio.server
        server.reportsDisconnects = false
        server.onDisconnect = { server.events.onConnected(PHONE) }
        gadget.say(INFO)
        advanceTimeBy(30_100)
        assertEquals(listOf<Central>(PHONE), server.disconnected)
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        assertFalse(gadget.logged.any { "not reported" in it })
        advanceTimeBy(5_000)
        assertTrue(window.state.value is PairingWindowState.Advertising)
        assertEquals(1, gadget.logged.count { it == "the end of a connection was not reported, device type 3" })
    }

    @Test
    fun `Saving is never shown for a phone that did not send tokens`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        gadget.reachesVm = { awaitCancellation() }
        gadget.io.hangs = true
        gadget.say(provision(), sealed = true)
        gadget.radio.phone.onDisconnected(PHONE)
        gadget.say(INFO, who = OTHER)
        gadget.io.hangs = false
        runCurrent()
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
    }

    @Test
    fun `progress of a phone that has just left does not count for the next`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.say(gadget.phone.hello())
        gadget.onLog = { line ->
            if (line == "TX status: pairing_confirmed") {
                gadget.radio.phone.onDisconnected(PHONE)
                gadget.radio.server.write(OTHER, byteArrayOf(1, 0), GattTarget.CCCD)
            }
        }
        gadget.say("""{"action":"pairing_client_finished"}""", sealed = true)
        assertEquals(PairingWindowState.PhoneConnected, window.state.value)
        // It has no session, so it makes way.
        assertEquals(AttStatus.SUCCESS, gadget.radio.server.write("synthetic-third", INFO.toByteArray()))
    }

    @Test
    fun `other callbacks go on while Android is asked for a connection`() = gadgetTest { gadget ->
        gadget.open()
        gadget.confirm()
        val server = gadget.radio.server
        var free = false
        server.onIsConnected = {
            val other = thread { server.events.onMtu(OTHER, 100) }
            other.join(TimeUnit.SECONDS.toMillis(5))
            free = !other.isAlive
        }
        server.write(OTHER, INFO.toByteArray())
        assertTrue(free)
    }

    @Test
    fun `a window that closes during a save waits for it, and tells the phone`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        gadget.reachesVm = { gadget.io.hangs = true; true } // So the save after it waits.
        gadget.say(provision(), sealed = true)
        assertNull(gadget.keeper.record?.pairing)
        window.close()
        advanceTimeBy(1_000)
        assertFalse(gadget.radio.server.closed)
        assertEquals(PairingWindowState.Saving, window.state.value)
        gadget.io.hangs = false
        assertEquals(listOf(status("auth_ok")), gadget.answers())
        assertEquals(PairingWindowState.Paired, window.state.value)
        advanceTimeBy(1_400)
        assertFalse(gadget.radio.server.closed)
        advanceTimeBy(200)
        gadget.assertReleased()
    }

    @Test
    fun `Paired stays when the phone leaves or another comes`() = gadgetTest { gadget ->
        val window = gadget.open()
        gadget.confirm()
        gadget.say(provision(), sealed = true)
        gadget.radio.phone.onDisconnected(PHONE)
        runCurrent()
        assertEquals(PairingWindowState.Paired, window.state.value)
        gadget.say(INFO, who = OTHER)
        assertEquals(PairingWindowState.Paired, window.state.value)
        advanceTimeBy(5_000)
        assertEquals(PairingWindowState.Paired, window.state.value)
    }

    @Test
    fun `the window tells whether there is an SDK token`() {
        val identity = GadgetRecord(PAIRED.identity)
        for (token in listOf(null, "synthetic-t1")) gadgetTest(FakeStore(identity.copy(sdkToken = token).encode())) {
            assertEquals(token != null, (it.open().state.value as PairingWindowState.Advertising).hasSdkToken)
        }
    }

    @Test
    fun `answers repeat what Android needs to match them`() = gadgetTest { gadget ->
        gadget.open()
        val server = gadget.radio.server
        val value = byteArrayOf(5, 6, 7)
        server.write(PHONE, value, prepared = true)
        server.write(PHONE, value, prepared = true, offset = 3)
        server.responses.last().let {
            assertEquals(3, it.offset)
            assertArrayEquals(value, it.value)
        }
        gadget.say("""{"action":"pairing_client_hello"}""")
        assertEquals(22, server.read(PHONE, offset = 22).offset)
        assertEquals(28, server.read(PHONE, offset = 28).offset)
    }

    @Test
    fun `only whole, plain writes to the CCCD count, and none to other attributes`() = gadgetTest { gadget ->
        val window = gadget.open()
        val server = gadget.radio.server
        for (target in listOf(GattTarget.OTHER, GattTarget.TX)) {
            assertEquals(AttStatus.WRITE_NOT_PERMITTED, server.write(PHONE, byteArrayOf(1, 0), target))
        }
        runCurrent()
        assertTrue(window.state.value is PairingWindowState.Advertising)
        fun cccd(vararg value: Byte, prepared: Boolean = false, offset: Int = 0) =
            server.write(PHONE, value, GattTarget.CCCD, prepared, offset)
        assertEquals(AttStatus.REQUEST_NOT_SUPPORTED, cccd(1, 0, prepared = true))
        assertEquals(AttStatus.INVALID_LENGTH, cccd(1))
        assertEquals(AttStatus.INVALID_LENGTH, cccd(1, 0, 0))
        assertEquals(AttStatus.INVALID_OFFSET, cccd(1, 0, offset = 1))
        assertArrayEquals(byteArrayOf(0, 0), server.read(PHONE, GattTarget.CCCD).value)
        assertEquals(AttStatus.SUCCESS, cccd(1, 0))
    }
}
