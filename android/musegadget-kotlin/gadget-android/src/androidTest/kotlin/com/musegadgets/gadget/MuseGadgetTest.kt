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

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.StrictMode
import androidx.test.platform.app.InstrumentationRegistry
import com.musegadgets.gadget.GadgetState.Connected
import com.musegadgets.gadget.GadgetState.NotPaired
import com.musegadgets.gadget.GadgetState.Offline
import java.io.File
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class MuseGadgetTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val muse = FakeMuse()
    private val radio = FakeRadio()
    private val store = MemoryStore()
    private val logged = CopyOnWriteArrayList<String>()
    private val opened = mutableListOf<MuseGadget>()
    private val token = "mg" + "st_" + "A".repeat(43)
    private val otherToken = "mg" + "st_" + "B".repeat(42) + "A"
    private val saved get() = GadgetRecord.decode(checkNotNull(store.saved))

    private fun config(embedded: String? = null) = GadgetConfig(
        "acme-lamp", "Acme Lamp", "Desk lamp", "1.0.0", dataNotice = "It is a lamp.", embeddedSdkToken = embedded,
    )

    private fun gadget(embedded: String? = null, open: () -> StateStore = { store }) =
        MuseGadget.create(context, config(embedded), muse.parts(open, radio) { logged += it }).also { opened += it }

    private fun MuseGadget.lamp() = command(
        "lamp.set", "Switch the lamp.", required = mapOf("on" to Param.boolean("true for on.")),
        optional = mapOf("note" to Param.string("Shown on it.")),
    ) { call ->
        if (call.stringOrNull("note") == "param-secret") throw IllegalStateException("thrown-secret")
        CommandResult.ok(mapOf("on" to call.boolean("on"), "is" to "payload-secret"))
    }

    private suspend fun MuseGadget.pair(replace: Boolean = false): List<String> {
        val window = pairing.open(replace = replace)
        window.state.first { it is PairingWindowState.Advertising }
        return FakePhone(radio).pair().also { window.state.first { it == PairingWindowState.Paired } }
    }

    private suspend fun MuseGadget.reaches(wanted: GadgetState) = withTimeout(60.seconds) { state.first { it == wanted } }

    private fun shell(command: String) =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().toString(Charsets.UTF_8) }

    private fun runs(seconds: Int = 60, test: suspend CoroutineScope.() -> Unit) =
        runBlocking { withTimeout(seconds.seconds) { test() } }

    private fun <T> onMainThread(block: () -> T): T {
        var result: Result<T>? = null
        instrumentation.runOnMainSync { result = runCatching(block) }
        return result!!.getOrThrow()
    }

    @After
    fun end() {
        runBlocking { opened.forEach { it.close() } }
        muse.close()
    }

    /** All of what was logged, here and by the libraries, on every way the tests take. */
    private fun assertNothingSecretLogged() {
        val secrets = listOf(
            token, otherToken, "device-access", "device-refresh", "HomeNet", "wifi-secret", "bearer-secret", "vm_id",
            "param-secret", "payload-secret", "thrown-secret", "Mia", "127.0.0.1", "synthetic",
            saved.identity.mac, saved.identity.bleName, saved.identity.nodeId, "Kitchen tablet",
        )
        val all = logged + shell("logcat -d --pid=${Process.myPid()} -s MuseGadget:V OkHttp:V okhttp.OkHttpClient:V").lines()
        assertTrue("something is logged", logged.size > 5)
        assertEquals(emptyList<String>(), all.filter { line -> secrets.any { it in line } })
    }

    @Test
    fun itPairsConnectsRunsCommandsAndForgets() = runs {
        val gadget = gadget()
        gadget.lamp()
        assertEquals(SdkTokenState.Missing, gadget.sdkToken.state.first { it != SdkTokenState.Unknown })
        assertTrue(gadget.sdkToken.set(" $token\n").await())
        assertEquals(SdkTokenState.Present(SdkToken.fingerprint(token)), gadget.sdkToken.state.value)
        gadget.start()
        gadget.reaches(NotPaired(NotPairedReason.NoPairing))
        assertEquals(listOf("pairing_confirmed", "wifi_connecting", "wifi_connected", "auth_ok"), gadget.pair())
        assertEquals("device-access", saved.pairing?.accessToken)
        assertEquals("warned only if the token is another", token.take(12), saved.pairing?.sdkTokenHint)
        gadget.reaches(Connected("Mia's Muse"))

        val payload = mapOf("on" to true, "is" to "payload-secret")
        assertEquals(mapOf("ok" to true, "payload" to payload), muse.invoke("lamp.set", mapOf("on" to true)))
        assertEquals(
            mapOf("ok" to false, "error" to "command failed"),
            muse.invoke("lamp.set", mapOf("on" to true, "note" to "param-secret")),
        )

        assertTrue(gadget.unpair())
        assertEquals(NotPaired(NotPairedReason.Unpaired), gadget.state.value)
        assertEquals("the window tells how it ended", PairingWindowState.Paired, gadget.pairing.window.value?.state?.value)
        assertNull(saved.pairing)
        assertEquals(token, saved.sdkToken)
        while (muse.links.last().closedAt == null) delay(10)
        assertEquals(1, muse.links.size)
        assertNothingSecretLogged()
    }

    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val network get() = manager.getNetworkCapabilities(manager.activeNetwork)

    private fun validated() = network?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)

    /** Also for the next test, whose phone would be told that the gadget is offline. */
    private suspend fun wifiIsBack() {
        shell("svc wifi enable")
        withTimeoutOrNull(60.seconds) {
            while (validated() != true || network?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) != true) {
                manager.activeNetwork?.let { manager.reportNetworkConnectivity(it, true) }
                delay(1000)
            }
        }
    }

    /** Row 20. The fake Muse is on the device itself, so only the monitor can end the link when the network goes. */
    @Test
    fun theLinkFollowsTheNetworkEndsWithItAndReturnsWithIt() = runs(180) {
        assumeTrue("only where nobody needs the network", Build.HARDWARE == "ranchu")
        val gadget = gadget()
        gadget.lamp()
        gadget.start()
        gadget.pair()
        gadget.reaches(Connected("Mia's Muse"))
        try {
            shell("svc wifi disable")
            // On to the mobile network, where the emulator has one.
            while (muse.links.size < 2) delay(10)
            gadget.reaches(Connected("Mia's Muse"))
            while (muse.links[0].closedAt == null) delay(10)
            val off = System.nanoTime()
            shell("svc data disable")
            gadget.reaches(Offline(WaitingFor.Network))
            val last = muse.links.last()
            while (last.closedAt == null) delay(10)
            val seconds = (last.closedAt!! - off) / 1e9
            assertTrue("closed at once, not after $seconds s", seconds < 10)
            val before = muse.links.size
            delay(3000)
            assertEquals("no attempt while offline", before, muse.links.size)
        } finally {
            shell("svc data enable")
            wifiIsBack()
        }
        gadget.reaches(Connected("Mia's Muse"))
        assertEquals(mapOf("on" to true, "is" to "payload-secret"), muse.invoke("lamp.set", mapOf("on" to true))["payload"])
        assertNothingSecretLogged()
    }

    /** Everything an app may call on its main thread, with the real store. */
    @Test
    fun nothingBlocksTheMainThread() {
        val violations = CopyOnWriteArrayList<String>()
        fun strictly(block: () -> Unit) {
            val before = onMainThread { StrictThread.run(violations, block) }
            // Android tells the policy's listener later.
            instrumentation.waitForIdleSync()
            onMainThread { StrictMode.setThreadPolicy(before) }
        }
        strictly { File(context.filesDir, "control").writeText("x") }
        assertFalse("the check finds a read", violations.isEmpty())
        violations.clear()

        strictly {
            val gadget = MuseGadget.create(context, config())
            opened += gadget
            gadget.lamp()
            gadget.sdkToken.set(token)
            gadget.sdkToken.fingerprint
            gadget.start()
            gadget.pairing.check()
            gadget.state.value
        }
        assertEquals(emptyList<String>(), violations)
        val gadget = opened.single()
        runs {
            gadget.reaches(NotPaired(NotPairedReason.NoPairing))
            assertTrue(gadget.sdkToken.clear().await())
            assertNull(gadget.sdkToken.fingerprint)
            assertTrue(gadget.reset())
        }
    }

    @Test
    fun aProcessHasOneGadget() = runs {
        val gadget = gadget()
        assertThrows(IllegalStateException::class.java) { MuseGadget.create(context, config()) }
        gadget.start()
        gadget.reaches(NotPaired(NotPairedReason.NoPairing))
        gadget.close()
        gadget().start()
    }

    @Test
    fun aSecondProcessWaitsAndErasesNothing() = runs {
        SealedStore.open(context).use { it.write(GadgetRecord(Identity("02:00:00:00:00:01"), sdkToken = token).encode()) }
        val other = OtherProcess.Handle(context)
        val gadget = try {
            other.call("open")
            gadget { SealedStore.open(context) }.also {
                it.start()
                it.reaches(GadgetState.StorageUnavailable)
                assertFalse(it.reset())
                assertFalse(it.unpair())
                assertFalse(it.sdkToken.clear().await())
                assertEquals(SdkTokenState.Unknown, it.sdkToken.state.value)
                assertEquals(listOf(PairingProblem.StorageUnavailable), it.pairing.check())
            }
        } finally {
            other.close()
        }
        gadget.reaches(NotPaired(NotPairedReason.NoPairing))
        assertEquals(SdkToken.fingerprint(token), gadget.sdkToken.fingerprint)
        assertTrue(gadget.reset())
    }

    @Test
    fun aLockedStoreIsNoNewInstall() = runs {
        val before = GadgetRecord(Identity("02:00:00:00:00:01"), sdkToken = token).encode()
        store.saved = before
        val locked = AtomicBoolean(true)
        val gadget = gadget { if (locked.get()) throw IOException("the device is locked") else store }
        gadget.start()
        gadget.reaches(GadgetState.StorageUnavailable)
        val window = gadget.pairing.open()
        assertEquals(
            PairingWindowState.Closed(PairingClosedReason.StorageUnavailable),
            window.state.first { it is PairingWindowState.Closed },
        )
        assertArrayEquals(before, store.saved)
        locked.set(false)
        gadget.reaches(NotPaired(NotPairedReason.NoPairing))
        assertArrayEquals(before, store.saved)
    }

    /** As the README has it. */
    private class Kept {
        var id: String? = null
        val data = mutableSetOf<String>()

        fun compare(now: String?) {
            if (now == id) return
            data.clear()
            id = now
        }
    }

    @Test
    fun anAppCanTellThatTheOwnerWasReplaced() = runs {
        val kept = Kept()
        val gadget = gadget()
        val states = CopyOnWriteArrayList<GadgetState>()
        gadget.start()
        gadget.pair()
        gadget.reaches(Connected("Mia's Muse"))
        kept.compare(gadget.pairingId.first())
        kept.data += "the first owner's"
        val watch = launch(Dispatchers.Unconfined) { gadget.state.collect { states += it } }
        while (radio.openAdverts.isNotEmpty()) delay(20)
        delay(200)
        gadget.pair(replace = true)
        gadget.reaches(Connected("Mia's Muse"))
        watch.cancel()
        assertFalse("no state tells", states.any { it is NotPaired })
        gadget.close()

        // The app's process ended before it had looked. The next one finds out.
        val next = gadget()
        val second = next.pairingId.first()
        kept.compare(second)
        assertEquals(emptySet<String>(), kept.data)
        assertEquals(saved.pairing?.pairingId, second)
        kept.data += "the second owner's"
        next.close()

        val again = gadget()
        kept.compare(again.pairingId.first())
        assertEquals("the same owner after a restart", setOf("the second owner's"), kept.data)
        assertTrue(again.unpair())
        assertNull(again.pairingId.first())
        assertNothingSecretLogged()
    }

    @Test
    fun aStopClosesTheWindowAndTheLink() = runs {
        val gadget = gadget()
        gadget.start()
        gadget.pair()
        gadget.reaches(Connected("Mia's Muse"))
        // The first window ends a moment after it has paired.
        while (radio.openAdverts.isNotEmpty()) delay(20)
        delay(200)
        val window = gadget.pairing.open(replace = true)
        window.state.first { it is PairingWindowState.Advertising }
        gadget.stop()
        assertEquals(PairingWindowState.Closed(PairingClosedReason.Cancelled), window.state.value)
        assertEquals(emptyList<Any>(), radio.openAdverts)
        assertEquals("Kitchen tablet", radio.adapterName ?: radio.name())
        assertEquals(GadgetState.Stopped, gadget.state.value)
        gadget.start()
        gadget.reaches(Connected("Mia's Muse"))
    }

    /** A connected gadget with an open window, which takes a moment to close. */
    private suspend fun busy(): Pair<MuseGadget, PairingWindow> {
        val gadget = gadget()
        gadget.start()
        gadget.pair()
        gadget.reaches(Connected("Mia's Muse"))
        while (radio.openAdverts.isNotEmpty()) delay(20)
        delay(200)
        val window = gadget.pairing.open(replace = true)
        window.state.first { it is PairingWindowState.Advertising }
        return gadget to window
    }

    @Test
    fun aStartWhileAStopWaitsCounts() = runs {
        val (gadget, window) = busy()
        val stopping = launch(start = CoroutineStart.UNDISPATCHED) { gadget.stop() }
        assertEquals("before anything has waited", GadgetState.Stopped, gadget.state.value)
        assertFalse(stopping.isCompleted)
        gadget.start()
        stopping.join()
        assertEquals(PairingWindowState.Closed(PairingClosedReason.Cancelled), window.state.value)
        assertNotEquals(GadgetState.Stopped, gadget.state.value)
        gadget.reaches(Connected("Mia's Muse"))
    }

    @Test
    fun aStopIsFinishedThoughItsCallerIsCancelled() = runs {
        val (gadget, window) = busy()
        val link = muse.links.last()
        val stopping = launch(start = CoroutineStart.UNDISPATCHED) { gadget.stop() }
        stopping.cancelAndJoin()
        window.state.first { it == PairingWindowState.Closed(PairingClosedReason.Cancelled) }
        while (link.closedAt == null || radio.name() != "Kitchen tablet") delay(20)
        assertEquals(GadgetState.Stopped, gadget.state.value)
    }

    @Test
    fun aResetClosesTheWindowAndErasesThoughItsCallerIsCancelled() = runs {
        val (gadget, window) = busy()
        val before = saved.identity
        val resetting = launch(start = CoroutineStart.UNDISPATCHED) { gadget.reset() }
        resetting.cancelAndJoin()
        gadget.reaches(NotPaired(NotPairedReason.NoPairing))
        assertEquals(PairingWindowState.Closed(PairingClosedReason.Cancelled), window.state.value)
        assertNotEquals(before, saved.identity)
        assertEquals(emptyList<Any>(), radio.openAdverts)
    }

    @Test
    fun aStoreThatFailsForAWhileIsReadThoughTheGadgetIsNotStarted() = runs {
        store.saved = GadgetRecord(Identity("02:00:00:00:00:01"), sdkToken = token).encode()
        val tries = AtomicInteger()
        val gadget = gadget { if (tries.incrementAndGet() < 4) throw IOException("synthetic") else store }
        while (gadget.sdkToken.fingerprint == null) delay(20)
        assertEquals(NotPaired(NotPairedReason.NoPairing), gadget.state.value)
    }

    @Test
    fun whatCouldNotBeSavedIsWrittenLaterThoughTheGadgetIsNotStarted() = runs {
        val pairing = SavedPairing(
            "p-1", "gadget-000001", "synthetic-a0", "synthetic-r0", "Sam", "", "", null, 5, "none",
        )
        store.saved = GadgetRecord(Identity("02:00:00:00:00:01"), pairing = pairing).encode()
        val tries = AtomicInteger()
        val faulty = object : StateStore by store {
            override fun write(record: ByteArray) =
                if (tries.incrementAndGet() < 4) throw IOException("synthetic") else store.write(record)
        }
        val gadget = gadget { faulty }
        assertFalse(gadget.unpair())
        while (saved.pairing != null) delay(20)
        assertEquals(NotPaired(NotPairedReason.Unpaired), gadget.state.value)
    }

    /** Google's servers are out of reach, as behind a DNS filter; Muse, here the fake one on the device, is not. */
    @Test
    fun aNetworkThatAndroidDoesNotValidateIsUsed() = runs(240) {
        assumeTrue("only where nobody needs the network", Build.HARDWARE == "ranchu")
        assumeTrue("a filter needs root", "uid=0" in shell("su 0 id"))
        fun filter(action: String) {
            for (tables in listOf("iptables", "ip6tables")) {
                for (port in listOf("udp --dport 53", "tcp --dport 53", "tcp --dport 80", "tcp --dport 443", "tcp --dport 853")) {
                    shell("su 0 $tables $action OUTPUT -p $port -j REJECT")
                }
            }
        }
        val gadget = gadget()
        gadget.lamp()
        try {
            // Android would change to the mobile network when the other is not validated, and rightly so.
            shell("svc data disable")
            delay(3000)
            gadget.start()
            gadget.pair()
            gadget.reaches(Connected("Mia's Muse"))
            val links = muse.links.size
            filter("-I")
            while (validated() != false) {
                manager.reportNetworkConnectivity(manager.activeNetwork, false)
                delay(1000)
            }
            delay(3000)
            assertEquals("the link is not cut", links, muse.links.size)
            assertEquals(Connected("Mia's Muse"), gadget.state.value)

            shell("svc wifi disable")
            gadget.reaches(Offline(WaitingFor.Network))
            shell("svc wifi enable")
            gadget.reaches(Connected("Mia's Muse"))
            assertEquals("still not validated", false, validated())
        } finally {
            filter("-D")
            wifiIsBack()
            shell("svc data enable")
        }
    }

    @Test
    fun commandsComeBeforeTheStart() {
        val gadget = gadget()
        gadget.lamp()
        assertThrows(IllegalArgumentException::class.java) { gadget.lamp() }
        gadget.start()
        assertThrows(IllegalStateException::class.java) {
            gadget.command("lamp.blink", "Blink.") { CommandResult.ok() }
        }
    }

    @Test
    fun aDeclarationThatIsTooLongDoesNotStart() {
        val gadget = gadget()
        gadget.command("lamp.set", "x".repeat(300_000)) { CommandResult.ok() }
        assertThrows(IllegalStateException::class.java) { gadget.start() }
    }

    @Test
    fun aTokenIsSavedForTheNextWindowAndNeverShown() = runs {
        val gadget = gadget(embedded = token)
        val refused = assertThrows(IllegalArgumentException::class.java) { gadget.sdkToken.set("not-a-token") }
        assertFalse("not-a-token" in refused.message.orEmpty())
        assertThrows(IllegalArgumentException::class.java) { config("not-a-token") }

        suspend fun tokenOfAWindow(): Boolean {
            val window = gadget.pairing.open()
            val advertising = window.state.first { it is PairingWindowState.Advertising } as PairingWindowState.Advertising
            window.close()
            window.state.first { it is PairingWindowState.Closed }
            return advertising.hasSdkToken
        }
        assertTrue("the built-in one", tokenOfAWindow())
        assertEquals(SdkToken.fingerprint(token), gadget.sdkToken.fingerprint)
        assertNull("it is not saved", saved.sdkToken)
        val set = gadget.sdkToken.set(otherToken)
        assertTrue(tokenOfAWindow())
        assertEquals(otherToken, saved.sdkToken)
        assertTrue(set.await())
        assertEquals("48 chars, sha256 ", gadget.sdkToken.fingerprint?.dropLast(8))
        assertTrue(gadget.sdkToken.clear().await())
        assertNull(saved.sdkToken)
        assertEquals(SdkToken.fingerprint(token), gadget.sdkToken.fingerprint)
        assertTrue(gadget.sdkToken.set(token).await())
        assertEquals("entered by a person, though it is the built-in one", token, saved.sdkToken)
    }

    @Test
    fun aGadgetPairsWithItsBuiltInToken() = runs {
        val gadget = gadget(embedded = token)
        gadget.start()
        gadget.pair()
        gadget.reaches(Connected("Mia's Muse"))
        assertEquals(token.take(12), saved.pairing?.sdkTokenHint)
        assertEquals(emptyList<String>(), logged.filter { "another SDK token" in it })
    }
}

/** Not in the test's class, which JUnit could then not load on Android 8.1: there is no `Violation` there. */
private object StrictThread {
    /** Returns the policy to put back. */
    fun run(violations: MutableList<String>, block: () -> Unit): StrictMode.ThreadPolicy {
        val before = StrictMode.getThreadPolicy()
        val policy = StrictMode.ThreadPolicy.Builder().detectAll()
        // Without a listener, Android 8.1 throws the violation where it happens.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            policy.penaltyListener({ it.run() }) { violations += it.javaClass.simpleName }
        } else {
            policy.penaltyDeath()
        }
        StrictMode.setThreadPolicy(policy.build())
        try {
            block()
        } catch (error: RuntimeException) {
            violations += error.javaClass.simpleName
        }
        return before
    }
}
