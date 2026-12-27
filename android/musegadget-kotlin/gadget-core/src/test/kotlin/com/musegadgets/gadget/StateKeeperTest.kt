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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

/** A store in memory whose writes can fail before or after the new record is in place. */
internal class FakeStore(var saved: ByteArray? = null) : StateStore {
    enum class Fault { BEFORE, AFTER }

    var readable = true

    /** How many of the next reads fail. */
    var failingReads = 0
    var reads = 0
    var writes = 0

    /** The numbers of the reads that fail, counted from 1. */
    val unreadable = mutableSetOf<Int>()

    /** Erasing then removes nothing, or only fails to say so. */
    var eraseFault: Fault? = null

    /** Runs before each write. */
    var beforeWrite: () -> Unit = {}

    /** What reading throws, when it does. */
    var readError: () -> Throwable = { IOException("synthetic-a0") }

    /** The fault of the write with this number, counted from 1. */
    val faults = mutableMapOf<Int, Fault>()

    /** Set by a fault if the process is to end there: nothing works any more. */
    var cutsPower = false
    var off = false

    override fun read(): ByteArray? {
        reads++
        if (!readable || off || reads in unreadable || failingReads-- > 0) throw readError()
        return saved
    }

    override fun write(record: ByteArray) {
        beforeWrite()
        if (off) throw IOException("off")
        val fault = faults[++writes]
        if (fault != Fault.BEFORE) saved = record
        if (fault != null) {
            off = cutsPower
            throw IOException("synthetic-r0")
        }
    }

    override fun erase() {
        if (off) throw IOException("off")
        if (eraseFault != Fault.BEFORE) saved = null
        if (eraseFault != null) throw IOException("synthetic-r0")
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class StateKeeperTest {
    @get:Rule
    val deadline: Timeout = Timeout.seconds(60)

    private val logged = mutableListOf<String>()

    private val hint = "mgst_AAAAAAA"

    /** The names and layout of the design, written by hand. */
    private val full = """{"identity":{"mac":"02:00:00:ab:cd:ef"},"sdk_token":"mgst_${"A".repeat(43)}",""" +
        """"pairing":{"pairing_id":"p-1","node_id":"gadget-abcdef","access_token":"synthetic-a0",""" +
        """"refresh_token":"synthetic-r0","username":"Zo\u00eb","api_url_v2":"https://api.muse.ai",""" +
        """"noise_host":"hatch.metaaivm.com","preferred_vm_id":"vm-1","access_token_saved_at":1700000000,""" +
        """"sdk_token_hint":"$hint"},"rotation":{"refresh_token_hash":"00ff","started_at":1700000001},""" +
        """"adapter_name":"Tablet"}"""

    private val pauses = mutableListOf<Long>()

    private fun keeper(store: StateStore) = StateKeeper(store, pause = { pauses += it }, log = { logged += it })

    private suspend fun loaded(store: StateStore) = keeper(store).also { it.load() }

    private val credentials = SetupCredentials("synthetic-a9", "synthetic-r9", "Sam", "", "https://api.muse.ai", "", "vm-9")

    private fun StateKeeper.pair(replacing: String?) = savePairing(credentials, replacing, "gadget-abcdef", "mgst_123456789", 5)

    @Test
    fun `no token is told from one that is not read yet`() = runBlocking {
        val store = FakeStore()
        store.readable = false
        val keeper = keeper(store)
        assertEquals(SdkTokenState.Unknown, keeper.sdkTokenState.value)
        keeper.load()
        assertEquals(SdkTokenState.Unknown, keeper.sdkTokenState.value)
        store.readable = true
        keeper.load()
        assertEquals(SdkTokenState.Missing, keeper.sdkTokenState.value)
        assertTrue(keeper.setSdkToken("mgst_" + "A".repeat(43)))
        assertTrue("${keeper.sdkTokenState.value}", keeper.sdkTokenState.value is SdkTokenState.Present)
        assertTrue(keeper.setSdkToken(null))
        assertEquals(SdkTokenState.Missing, keeper.sdkTokenState.value)
        assertTrue(keeper.setSdkToken("mgst_" + "A".repeat(43)))
        assertTrue(keeper.reset())
        assertEquals(SdkTokenState.Missing, keeper.sdkTokenState.value)

        store.saved = "{}".toByteArray()
        assertEquals(SdkTokenState.Unknown, loaded(store).sdkTokenState.value)
        val builtIn = StateKeeper(FakeStore(), embeddedSdkToken = "built in").also { it.load() }
        assertEquals(SdkTokenState.Present(SdkToken.fingerprint("built in")), builtIn.sdkTokenState.value)
    }

    @Test
    fun `whoever sees the state sees the token's too`() = runBlocking {
        val keeper = StateKeeper(FakeStore(), embeddedSdkToken = "built in")
        val seen = async(Dispatchers.Unconfined) {
            keeper.state.first { it is StoredState.Ready }
            keeper.sdkTokenState.value
        }
        keeper.load()
        assertTrue(seen.await() is SdkTokenState.Present)
    }

    @Test
    fun `the record has the layout of the design`() {
        val record = GadgetRecord.decode(full.toByteArray())
        assertEquals(
            GadgetRecord(
                Identity("02:00:00:ab:cd:ef"), "mgst_" + "A".repeat(43),
                SavedPairing(
                    "p-1", "gadget-abcdef", "synthetic-a0", "synthetic-r0", "Zo\u00eb", "https://api.muse.ai",
                    "hatch.metaaivm.com", "vm-1", 1700000000, "mgst_AAAAAAA",
                ),
                RotationJournal("00ff", 1700000001), "Tablet",
            ),
            record,
        )
        assertEquals(full, String(record.encode()))
        val bare = """{"identity":{"mac":"02:00:00:ab:cd:ef"}}"""
        assertEquals(bare, String(GadgetRecord.decode(bare.toByteArray()).encode()))
        assertFalse("synthetic" in "$record ${record.pairing} ${StoredState.Ready(record)}" || "mgst" in "$record")
    }

    @Test
    fun `a server that is not on the list becomes the default`() {
        val record = GadgetRecord.decode(
            full.replace("https://api.muse.ai", "https://api.muse.ai.evil.example")
                .replace("hatch.metaaivm.com", "evil.example").toByteArray(),
        )
        assertEquals("" to "", record.pairing!!.apiUrlV2 to record.pairing!!.noiseHost)
    }

    @Test
    fun `a damaged record is unreadable, never a new install`() = runBlocking {
        val damaged = listOf(
            "", "{}", "[]", full.dropLast(1), full.replace("02:00:00:ab:cd:ef", "02:00:00:AB:CD:EF"),
            full.replace("synthetic-r0", " "), full.replace("\"p-1\"", "null"), full.replace("gadget-abcdef", "gadget"),
            full.replace("1700000000", "-1"), full.replace("1700000000", "\"1\""), full.replace("\"Tablet\"", "[]"),
        ).map { it.toByteArray() } + full.replace("Zo\\u00eb", "@").toByteArray().also { it[it.indexOf('@'.code.toByte())] = -1 }
        for (bytes in damaged) {
            val store = FakeStore(bytes)
            val keeper = keeper(store)
            assertSame(String(bytes), StoredState.Unreadable, keeper.load())
            assertFalse(keeper.update { it })
            assertFalse(keeper.setSdkToken(null))
            assertFalse(keeper.pair(null))
            assertEquals(PairingEnd.OTHER_PAIRING, keeper.endPairing("p-1"))
            assertFalse(keeper.isCurrent("p-1"))
            assertTrue(keeper.flush())
            assertEquals(0, store.writes)
            assertArrayEquals(bytes, store.saved)
        }
        assertFalse(logged.any { "synthetic" in it })
    }

    @Test
    fun `a store that fails to read says nothing about the record, unless it says so`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { readable = false }
        val keeper = keeper(store)
        assertSame(StoredState.Unavailable, keeper.load())
        store.readError = { StackOverflowError() }
        assertSame(StoredState.Unavailable, keeper.load())
        store.readError = { DamagedRecordException() }
        assertSame(StoredState.Unreadable, keeper.load())
        assertEquals(0, store.writes)
        store.readable = true
        assertEquals("p-1", (keeper.load() as StoredState.Ready).record.pairing?.pairingId)
        val errors = listOf("IOException", "StackOverflowError", "DamagedRecordException")
        assertEquals(errors.map { "the saved state cannot be read: $it" }, logged)
    }

    @Test
    fun `only a reset ends an unreadable state`() = runBlocking {
        val store = FakeStore("damaged".toByteArray())
        val keeper = loaded(store)
        assertTrue(keeper.reset())
        val fresh = checkNotNull(keeper.record)
        assertNull(fresh.pairing)
        assertEquals(fresh, loaded(store).record)
    }

    @Test
    fun `a new install has an identity that stays`() = runBlocking {
        val store = FakeStore()
        val first = checkNotNull(loaded(store).record)
        assertEquals(GadgetRecord(first.identity), first)
        assertEquals(first, loaded(store).record)
        assertNotEquals(first.identity, loaded(FakeStore()).record!!.identity)
    }

    @Test
    fun `a new install that cannot be written yet works and is written later`() = runBlocking {
        val store = FakeStore().apply { faults[1] = FakeStore.Fault.BEFORE }
        val keeper = loaded(store)
        val identity = keeper.record!!.identity
        assertNull(store.saved)
        assertTrue(keeper.flush())
        assertEquals(identity, loaded(store).record!!.identity)
        val writes = store.writes
        assertTrue(keeper.flush())
        assertEquals("nothing left to write", writes, store.writes)
    }

    @Test
    fun `identities are made as the Linux client makes them`() {
        val random = listOf("000000000000", "ffffffffffff", "0102030a0b0c", "fd99887766aa")
        val expected = PythonApi.ask("identities" to random)["identities"]
        assertEquals(expected, random.map { Identity.from(unhex(it)).run { listOf(mac, nodeId, deviceId, bleName) } })
    }

    @Test
    fun `tokens are named as the Linux client names them`() = runBlocking {
        val tokens = listOf("synthetic-r0", "mgst_${"b".repeat(43)}")
        val answer = PythonApi.ask("token_hashes" to tokens, "token_hints" to tokens + null)
        val pairing = GadgetRecord.decode(full.toByteArray()).pairing!!
        assertEquals(answer["token_hashes"], tokens.map { pairing.copy(refreshToken = it).refreshTokenHash })
        assertEquals(answer["token_hints"], (tokens + null).map(SdkToken::hint))
    }

    @Test
    fun `a built-in SDK token counts while there is no other, and is never saved`() = runBlocking {
        val builtIn = "mgst_" + "c".repeat(42) + "A"
        val typed = "mgst_" + "b".repeat(42) + "A"
        val store = FakeStore()
        fun saved() = GadgetRecord.decode(store.saved!!).sdkToken
        val keeper = StateKeeper(store, embeddedSdkToken = builtIn)
        // Without a load first: whoever loads after this call must find it.
        assertTrue(keeper.setSdkToken(typed))
        // What an app sees at the same moment.
        fun StateKeeper.token() = sdkToken(record!!).also {
            assertEquals(SdkTokenState.Present(SdkToken.fingerprint(it!!)), sdkTokenState.value)
        }
        assertEquals(listOf(typed, typed), listOf(saved(), keeper.token()))
        assertTrue(keeper.setSdkToken(null))
        assertEquals(listOf(null, builtIn), listOf(saved(), keeper.token()))
        assertTrue(keeper.update { it.copy(adapterName = "Kitchen") })
        assertNull(saved())
        val rebuilt = StateKeeper(store, embeddedSdkToken = typed).also { it.load() }
        assertEquals("the app was built again with another", typed, rebuilt.token())
        assertTrue(rebuilt.reset())
        assertEquals(listOf(null, typed), listOf(saved(), rebuilt.token()))
    }

    @Test
    fun `a token that a person enters is saved also when it is the built-in one`() = runBlocking {
        val token = "mgst_" + "c".repeat(42) + "A"
        val store = FakeStore()
        assertTrue(StateKeeper(store, embeddedSdkToken = token).setSdkToken(token))
        val rebuilt = StateKeeper(store).also { it.load() }
        assertEquals("the app was built again without one", token, rebuilt.sdkToken(rebuilt.record!!))
    }

    @Test
    fun `a pairing is saved though the one it replaces has ended meanwhile`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        assertEquals(PairingEnd.ENDED_AND_SAVED, keeper.endPairing("p-1"))
        assertTrue(keeper.pair("p-1"))
        assertEquals("synthetic-a9", loaded(store).record!!.pairing?.accessToken)
        assertFalse("another one is there now", keeper.pair("p-1"))
        assertFalse(keeper.pair(null))
    }

    @Test
    fun `a pairing made for an erased identity is refused`() = runBlocking {
        val store = FakeStore(GadgetRecord(Identity("02:00:00:ab:cd:ef")).encode())
        val keeper = loaded(store)
        assertTrue(keeper.reset())
        assertFalse(keeper.pair(null))
        assertNull(loaded(store).record!!.pairing)
    }

    @Test
    fun `a reset keeps the Bluetooth name to put back, and the one it is put in place of`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        // Without a load first: the reset itself must look.
        assertTrue(keeper(store).reset())
        val fresh = loaded(store).record!!
        assertEquals(GadgetRecord(fresh.identity, adapterName = "Tablet", gadgetName = "MuseGadgetABCDEF"), fresh)
        assertTrue(loaded(store).reset())
        assertEquals("after two resets", "MuseGadgetABCDEF", loaded(store).record!!.nameInItsPlace)
        assertEquals("nothing to put back", null, loaded(FakeStore()).also { it.reset() }.record!!.gadgetName)
    }

    @Test
    fun `an SDK token is checked, kept across unpairing, and not in the refusal`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        val token = "mgst_" + "b".repeat(42) + "A"
        for (bad in listOf("", "b", token.dropLast(1), token.dropLast(1) + "B", token + "A", "x$token")) {
            val error = runCatching { keeper.setSdkToken(bad) }.exceptionOrNull()
            assertTrue(bad, error is IllegalArgumentException && "bbb" !in error.message!!)
        }
        assertTrue(keeper.setSdkToken("$token\n"))
        assertEquals(PairingEnd.ENDED_AND_SAVED, keeper.endPairing("p-1"))
        val left = loaded(store).record!!
        assertEquals(GadgetRecord(Identity("02:00:00:ab:cd:ef"), token, adapterName = "Tablet"), left)
        assertTrue(keeper.setSdkToken(null))
        assertNull(loaded(store).record!!.sdkToken)
    }

    @Test
    fun `a new pairing replaces the old one and its rotation in one write`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        assertTrue(keeper.pair("p-1"))
        assertEquals(1, store.writes)
        val saved = loaded(store).record!!
        val id = saved.pairing!!.pairingId
        assertEquals(
            SavedPairing(id, "gadget-abcdef", "synthetic-a9", "synthetic-r9", "Sam", "https://api.muse.ai", "", "vm-9", 5, "mgst_1234567"),
            saved.pairing,
        )
        assertNull(saved.rotation)
        assertEquals("Tablet", saved.adapterName)
        assertTrue(keeper.isCurrent(id))
        assertFalse(keeper.isCurrent("p-1"))
        assertFalse("made over another pairing than this", keeper.pair("p-1"))
        assertTrue(keeper.pair(id))
        assertNotEquals(id, keeper.record!!.pairing!!.pairingId)
    }

    @Test
    fun `a failed save keeps the old pairing, and one that landed counts`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.BEFORE; faults[2] = FakeStore.Fault.AFTER }
        val keeper = loaded(store)
        assertFalse(keeper.pair("p-1"))
        assertTrue(keeper.isCurrent("p-1"))
        assertEquals(full, String(store.saved!!))
        assertTrue(keeper.pair("p-1"))
        assertEquals(loaded(store).record, keeper.record)
        assertFalse(keeper.isCurrent("p-1"))
    }

    @Test
    fun `an unpair counts at once and is written when it can be`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.BEFORE; faults[2] = FakeStore.Fault.BEFORE }
        val keeper = loaded(store)
        assertEquals(PairingEnd.OTHER_PAIRING, keeper.endPairing("p-0"))
        assertEquals(PairingEnd.ENDED_NOT_SAVED, keeper.endPairing("p-1"))
        assertNull(keeper.record!!.pairing)
        assertFalse(keeper.flush())
        assertEquals(full, String(store.saved!!))
        assertTrue(keeper.flush())
        assertNull(loaded(store).record!!.pairing)
        assertNull(loaded(store).record!!.rotation)
    }

    @Test
    fun `changes made at once are all kept`() = runBlocking {
        val store = FakeStore(full.replace("\"Tablet\"", "\"0\"").toByteArray())
        val keeper = loaded(store)
        val start = CountDownLatch(1)
        val threads = List(8) {
            thread {
                start.await()
                runBlocking { repeat(100) { keeper.update { r -> r.copy(adapterName = "${r.adapterName!!.toInt() + 1}") } } }
            }
        }
        start.countDown()
        threads.forEach { it.join(TimeUnit.SECONDS.toMillis(30)) }
        assertEquals("800", loaded(store).record!!.adapterName)
    }

    @Test
    fun `the sink checks the token with the API and saves over the pairing it was made for`() = runBlocking {
        val vms = """{"vm_list": [{"vm_url": "wss://a.b/", "vm_auth_token": "t"}]}"""
        LoopbackServer { LoopbackServer.response(200, if (it.bearer == "synthetic-a9") vms else "{}") }.use { server ->
            val api = MuseApi("agent", okhttp3.OkHttpClient(), allowed = setOf(server.url))
            val keeper = loaded(FakeStore(full.toByteArray()))
            val sink = PairingSink(keeper, api, "gadget-abcdef", null) { 7 }
            val late = PairingSink(keeper, api, "gadget-abcdef", null) { 8 }
            assertNull(sink.check(credentials))
            assertEquals(PairingFailure.NoMuse, sink.check(SetupCredentials("other", "r", "", "", "", "", null)))
            assertTrue(sink.save(credentials))
            assertFalse(late.save(credentials))
            assertEquals(7L to "none", keeper.record!!.pairing!!.run { accessTokenSavedAt to sdkTokenHint })
        }
    }

    @Test
    fun `the sink tells what the API's answer means`() = runBlocking {
        val meanings = mapOf(
            200 to PairingFailure.NoMuse, 401 to PairingFailure.AccessRefused, 403 to PairingFailure.AccessRefused,
            302 to PairingFailure.MuseUnreachable, 504 to PairingFailure.MuseUnreachable, null to PairingFailure.MuseUnreachable,
        )
        for ((status, meaning) in meanings) {
            val api = object : VmApi {
                override suspend fun fetchVms(accessToken: String, apiUrlV2: String) = FetchAnswer(emptyList(), status)

                override suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String) = WakeAnswer(null)
            }
            assertEquals("$status", meaning, PairingSink(loaded(FakeStore()), api, "gadget-abcdef", null).check(credentials))
        }
    }

    @Test
    fun `a record that would not read back the same is never written`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        val old = keeper.record!!
        fun paired(change: SavedPairing.() -> SavedPairing) = old.copy(pairing = old.pairing!!.change())
        val bad = listOf(
            paired { copy(accessToken = " ") }, paired { copy(refreshToken = "\t") }, paired { copy(pairingId = "") },
            paired { copy(nodeId = "gadget") }, paired { copy(accessTokenSavedAt = -1) },
            paired { copy(apiUrlV2 = "https://evil.example") }, old.copy(rotation = RotationJournal("00ff", -1)),
            old.copy(adapterName = "\ud800"), old.copy(identity = Identity("02")),
        )
        for (next in bad) {
            assertFalse(keeper.update { next })
            assertSame(old, keeper.record)
        }
        assertEquals(0, store.writes)
        assertTrue(keeper.flush())
        assertFalse(logged.any { "evil" in it || "synthetic" in it })
    }

    @Test
    fun `a blank token from the phone is not saved`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        for ((access, refresh) in listOf(" " to "r", "a" to " ", "\n" to "\u2003")) {
            val blank = SetupCredentials(access, refresh, "Sam", "", "", "", null)
            assertFalse(keeper.savePairing(blank, "p-1", "gadget-abcdef", null, 5))
        }
        assertEquals(full, String(store.saved!!))
        assertTrue(keeper.isCurrent("p-1"))
    }

    @Test
    fun `a change that was said to have failed stays undone, and the next is made though nothing can be read`() = runBlocking {
        for (fault in FakeStore.Fault.values()) {
            for (flushes in listOf(false, true)) {
                val store = FakeStore(full.toByteArray()).apply { faults[1] = fault }
                val keeper = loaded(store)
                store.readable = false
                assertFalse(keeper.update { it.copy(adapterName = "New") })
                assertEquals("Tablet", keeper.record!!.adapterName)
                assertTrue(keeper.unsaved.value)
                if (flushes) assertTrue(keeper.flush())
                assertTrue(keeper.update { it.copy(sdkToken = null) })
                assertFalse(keeper.unsaved.value)
                assertEquals("$fault", "Tablet" to null, keeper.record!!.run { adapterName to sdkToken })
                store.readable = true
                assertEquals(keeper.record, loaded(store).record)
            }
        }
    }

    @Test
    fun `whatever fails while a phone waits, it is told what a restart finds, or the old pairing is written later`() {
        val faults = listOf(null) + FakeStore.Fault.values()
        val cases = (0 until 81 * 128).map { n ->
            val writes = listOf(1, 3, 9, 27).map { faults[n / 128 / it % 3] }
            writes to (0..6).filter { n shr it and 1 == 1 }.map { it + 2 }
        }
        val seen = mutableSetOf<Pair<Boolean, Boolean>>()
        for (case in cases) runBlocking {
            val store = FakeStore(full.toByteArray())
            case.first.forEachIndexed { at, fault -> if (fault != null) store.faults[at + 1] = fault }
            store.unreadable += case.second
            val keeper = loaded(store)
            val told = keeper.pair("p-1")
            val unsaved = keeper.unsaved.value
            seen += told to unsaved
            store.unreadable.clear()
            store.faults.clear()
            val afterRestart = loaded(store).record
            assertEquals("$case", !told, keeper.isCurrent("p-1"))
            if (told) assertFalse("$case", unsaved)
            if (!unsaved) assertEquals("$case", keeper.record, afterRestart)
            assertTrue("$case", keeper.flush())
            assertEquals("$case", keeper.record, loaded(store).record)
        }
        assertEquals("told, unsaved", setOf(true to false, false to false, false to true), seen)
    }

    @Test
    fun `a failed write that left the old record leaves nothing to write`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.BEFORE }
        val keeper = loaded(store)
        assertFalse(keeper.update { it.copy(adapterName = "New") })
        assertFalse(keeper.unsaved.value)
        assertTrue(keeper.flush())
        assertEquals(1, store.writes)
    }

    @Test
    fun `a pairing that the phone was told had failed is taken back once the storage works, whoever waits for it`() = runTest {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER }
        for (write in 2..6) store.faults[write] = FakeStore.Fault.BEFORE
        val keeper = StateKeeper(store, DirectDispatcher, pause = {}).also { it.load() }
        backgroundScope.launch { keeper.keepSaved() }
        store.readable = false
        assertFalse(keeper.pair("p-1"))
        assertTrue("synthetic-r9" in String(store.saved!!))
        advanceTimeBy(5_000)
        assertTrue(keeper.unsaved.value)
        advanceTimeBy(2_000)
        assertFalse("written, though nothing can be read", keeper.unsaved.value)
        assertEquals(full, String(store.saved!!))
    }

    @Test
    fun `a reset that fails changes nothing, and what it has erased is written again`() = runBlocking {
        for (fault in FakeStore.Fault.values()) {
            val store = FakeStore(full.toByteArray()).apply { eraseFault = fault }
            val keeper = loaded(store)
            assertFalse(keeper.reset())
            assertTrue(keeper.isCurrent("p-1"))
            assertTrue(keeper.unsaved.value)
            assertTrue(keeper.flush())
            assertEquals(full, String(store.saved!!))
            store.eraseFault = null
            assertTrue(keeper.reset())
            assertNull(loaded(store).record!!.pairing)
        }
        val damaged = loaded(FakeStore("damaged".toByteArray()).apply { eraseFault = FakeStore.Fault.BEFORE })
        assertFalse(damaged.reset())
        assertFalse("there is nothing to write", damaged.unsaved.value)
    }

    @Test
    fun `an Error in a write leaves the outcome unknown too`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        store.beforeWrite = { store.readable = false; throw StackOverflowError() }
        assertFalse(keeper.update { it.copy(adapterName = "New") })
        assertFalse(keeper.flush())
        store.beforeWrite = {}
        assertTrue(keeper.flush())
    }

    @Test
    fun `a new pairing that may be in the store is taken back before the phone hears of a failure`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER }
        val keeper = loaded(store)
        store.readable = false
        assertFalse(keeper.pair("p-1"))
        assertEquals(full, String(store.saved!!))
        assertTrue(keeper.flush())
        assertTrue(keeper.isCurrent("p-1"))
    }

    @Test
    fun `a new pairing that turns out to be in the store counts`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER }
        val keeper = loaded(store)
        store.failingReads = 1
        assertTrue(keeper.pair("p-1"))
        assertEquals("synthetic-r9", keeper.record!!.pairing!!.refreshToken)
        assertEquals(keeper.record, loaded(store).record)
        assertEquals(1, store.writes)
    }

    @Test
    fun `a new pairing that cannot be taken back yet is taken back by the next write`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        for (write in 1..4) store.faults[write] = if (write == 1) FakeStore.Fault.AFTER else FakeStore.Fault.BEFORE
        val keeper = loaded(store)
        store.readable = false
        assertFalse(keeper.unsaved.value)
        assertFalse(keeper.pair("p-1"))
        assertEquals("with pauses between the tries", listOf(0L, 100, 400), pauses)
        assertTrue(keeper.unsaved.value)
        assertTrue(keeper.isCurrent("p-1"))
        assertTrue("synthetic-r9" in String(store.saved!!))
        store.readable = true
        store.faults[store.writes + 1] = FakeStore.Fault.BEFORE
        assertFalse(keeper.flush())
        assertTrue(keeper.update { it })
        assertEquals(full, String(store.saved!!))
        assertFalse(keeper.unsaved.value)
        assertTrue(keeper.flush())
    }

    @Test
    fun `an unpair counts whatever an earlier write left in the store`() = runBlocking {
        for (written in listOf(true, false)) {
            val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER }
            if (!written) store.faults[2] = FakeStore.Fault.BEFORE
            val keeper = loaded(store)
            store.readable = false
            assertFalse(keeper.update { it.copy(pairing = it.pairing!!.copy(refreshToken = "synthetic-r1")) })
            assertEquals(if (written) PairingEnd.ENDED_AND_SAVED else PairingEnd.ENDED_NOT_SAVED, keeper.endPairing("p-1"))
            assertNull(keeper.record!!.pairing)
            store.readable = true
            assertEquals(if (written) null else "synthetic-r1", loaded(store).record!!.pairing?.refreshToken)
            assertTrue(keeper.flush())
            assertNull(keeper.record!!.pairing)
            assertNull(loaded(store).record!!.pairing)
        }
    }

    @Test
    fun `an unpair is not undone by what an earlier write left`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER; faults[2] = FakeStore.Fault.BEFORE }
        val keeper = loaded(store)
        store.failingReads = 1
        assertFalse(keeper.update { it.copy(pairing = it.pairing!!.copy(refreshToken = "synthetic-r1")) })
        assertEquals(PairingEnd.ENDED_NOT_SAVED, keeper.endPairing("p-1"))
        assertTrue(keeper.flush())
        assertNull(keeper.record!!.pairing)
        assertNull(loaded(store).record!!.pairing)
    }

    @Test
    fun `a change is made even if its caller is cancelled while it waits`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = loaded(store)
        val writing = CountDownLatch(1)
        val release = CountDownLatch(1)
        store.beforeWrite = {
            writing.countDown()
            check(release.await(30, TimeUnit.SECONDS))
        }
        val first = launch(start = CoroutineStart.UNDISPATCHED) { keeper.update { it.copy(adapterName = "1") } }
        check(writing.await(30, TimeUnit.SECONDS))
        val second = launch(start = CoroutineStart.UNDISPATCHED) { keeper.update { it.copy(adapterName = it.adapterName + "2") } }
        second.cancel()
        release.countDown()
        first.join()
        second.join()
        assertTrue(keeper.flush())
        assertEquals("12", loaded(store).record!!.adapterName)
    }

    @Test
    fun `a record that was read is not read again`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        val keeper = keeper(store)
        val first = keeper.load()
        store.saved = null
        assertSame(first, keeper.load())
        assertEquals(1, store.reads)
    }

    @Test
    fun `what the store lacks is not forgotten over a later doubt`() = runBlocking {
        val store = FakeStore(full.toByteArray())
        for (write in 1..2) store.faults[write] = FakeStore.Fault.BEFORE
        val keeper = loaded(store)
        assertEquals(PairingEnd.ENDED_NOT_SAVED, keeper.endPairing("p-1"))
        store.failingReads = 1
        assertFalse(keeper.update { it.copy(adapterName = "New") })
        assertTrue(keeper.unsaved.value)
        assertTrue(keeper.flush())
        assertFalse(keeper.unsaved.value)
        assertNull(loaded(store).record!!.pairing)
    }

    @Test
    fun `a write with an unknown outcome is unsaved until the old record is written again`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.AFTER }
        val keeper = loaded(store)
        store.failingReads = 1
        assertFalse(keeper.update { it.copy(adapterName = "New") })
        assertTrue(keeper.unsaved.value)
        assertTrue(keeper.flush())
        assertFalse(keeper.unsaved.value)
        assertEquals("Tablet", keeper.record!!.adapterName)
        assertEquals(full, String(store.saved!!))
    }

    @Test
    fun `rotated tokens count at once, but only for the tokens they came from and if they can be stored`() = runBlocking {
        val store = FakeStore(full.toByteArray()).apply { faults[1] = FakeStore.Fault.BEFORE }
        val keeper = loaded(store)
        val old = keeper.record!!.pairing!!
        val new = old.copy(accessToken = "synthetic-a1", refreshToken = "synthetic-r1")
        assertEquals(RotatedPair.MALFORMED, keeper.takeRotated(old, new.copy(refreshToken = "\ud800")))
        assertEquals(RotatedPair.OTHER_PAIRING, keeper.takeRotated(old.copy(pairingId = "p-0"), new))
        assertEquals(RotatedPair.OTHER_PAIRING, keeper.takeRotated(new, new))
        assertEquals(old to 0, keeper.record!!.pairing to store.writes)
        assertEquals(RotatedPair.TAKEN, keeper.takeRotated(old, new))
        assertEquals(new to null, keeper.record!!.run { pairing to rotation })
        assertEquals(full, String(store.saved!!))
        assertTrue(keeper.unsaved.value)
        assertTrue(keeper.flush())
        assertEquals(keeper.record, loaded(store).record)
    }
}
