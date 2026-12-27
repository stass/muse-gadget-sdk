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
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

@OptIn(ExperimentalCoroutinesApi::class)
class TokenRotatorTest {
    /** A broken rotation can leave a test waiting for ever. */
    @get:Rule
    val deadline: Timeout = Timeout.seconds(30)

    /** The server's side: tokens `synthetic-r<n>`, of which it takes the newest and the one before. */
    private class Server : TokenRefresher {
        var generation = 0
        val requests = CopyOnWriteArrayList<String>()
        val sdkTokens = CopyOnWriteArrayList<String?>()

        /** Answers in place of the server, which then has not used the token. */
        var refusal: Int? = null
        var losesAnswer = false
        var beforeAnswer: suspend () -> Unit = {}

        override suspend fun refresh(refreshToken: String, deviceId: String, apiUrlV2: String, sdkToken: String?): RefreshAnswer {
            requests += refreshToken
            sdkTokens += sdkToken
            assertEquals("gadget-abcdef", deviceId)
            refusal?.let { return RefreshAnswer(null, it.takeIf { status -> status > 0 }) }
            val presented = refreshToken.removePrefix("synthetic-r").toInt()
            if (generation - presented !in 0..1) return RefreshAnswer(null, 401)
            val answer = ++generation
            beforeAnswer()
            if (losesAnswer) return RefreshAnswer(null, RefreshAnswer.NO_ANSWER)
            return RefreshAnswer(TokenPair("synthetic-a$answer", "synthetic-r$answer"), 200)
        }
    }

    private val hash0 = PythonApi.ask("token_hashes" to listOf("synthetic-r0")).let { (it["token_hashes"] as List<*>)[0] as String }
    private val due = SavedPairing("p-1", "gadget-abcdef", "synthetic-a0", "synthetic-r0", "Sam", "", "", null, 1_000, "none")
    private val paired = GadgetRecord(Identity("02:00:00:ab:cd:ef"), pairing = due)
    private val store = FakeStore(paired.encode())
    private val server = Server()
    private val logged = CopyOnWriteArrayList<String>()
    private var monotonic = 0L
    private var wall = 1_000 + TokenRotator.ROTATE_AFTER_S

    private inner class Process(dispatcher: CoroutineDispatcher = Dispatchers.Default) {
        val keeper = StateKeeper(store, dispatcher, log = { logged += it })
        val rotator = TokenRotator(
            keeper, server, "embedded", dispatcher, monotonicMillis = { monotonic }, wallSeconds = { wall }, log = { logged += it },
        )
        val pairing get() = checkNotNull(keeper.record?.pairing)

        init {
            if (dispatcher === Dispatchers.Default) runBlocking { keeper.load() }
        }
    }

    /** One on the test's virtual clock. */
    private suspend fun TestScope.process() = Process(StandardTestDispatcher(testScheduler)).also { it.keeper.load() }

    private fun saved() = GadgetRecord.decode(store.saved!!)

    private val rotated = due.copy(accessToken = "synthetic-a1", refreshToken = "synthetic-r1", accessTokenSavedAt = wall)

    private fun holdEnds() {
        monotonic += TokenRotator.RETRY_MS
        wall += TokenRotator.RETRY_MS / 1000
    }

    /** Every try to save the rotated pair fails. The write before them is the journal's. */
    private fun failSaves(fault: FakeStore.Fault) {
        for (i in 0..3) store.faults[store.writes + 2 + i] = fault
    }

    /** After the API took the access token, or [rejected] it. */
    private suspend fun Process.check(rejected: Boolean = false) = rotator.check(pairing, if (rejected) 401 else 200)

    private fun assertUses(expected: SavedPairing, decision: TokenDecision) =
        assertEquals(expected, (decision as TokenDecision.Use).pairing)

    @Test
    fun `tokens rotate at three hours, with one request and two writes`() = runBlocking {
        val process = Process()
        wall--
        assertUses(due, process.check())
        assertEquals(0, server.requests.size + store.writes)
        wall++
        var journal: RotationJournal? = null
        server.beforeAnswer = { journal = saved().rotation }
        assertUses(rotated, process.check())
        assertEquals("written before the request", RotationJournal(hash0, wall), journal)
        assertEquals(paired.copy(pairing = rotated), saved())
        assertEquals(listOf("synthetic-r0"), server.requests)
        assertEquals(listOf("embedded"), server.sdkTokens)
        assertEquals(2, store.writes)
        assertUses(rotated, process.check())
        assertEquals(1, server.requests.size)
        assertFalse(logged.any { "synthetic" in it })
    }

    @Test
    fun `the maker's saved SDK token goes before the built-in one`() = runBlocking {
        val token = "mgst_" + "A".repeat(43)
        store.saved = paired.copy(sdkToken = token).encode()
        Process().check()
        assertEquals(listOf(token), server.sdkTokens)
    }

    @Test
    fun `a rejected access token rotates at any age`() = runBlocking {
        wall = 1_001
        assertEquals("synthetic-a1", (Process().check(rejected = true) as TokenDecision.Use).pairing.accessToken)
    }

    @Test
    fun `a refused token ends the pairing`() = runBlocking {
        server.refusal = 401
        val process = Process()
        assertSame(TokenDecision.Revoked, process.check())
        assertEquals(paired.copy(pairing = null), saved())
        assertFalse(process.keeper.isCurrent("p-1"))
        assertEquals(1, server.requests.size)
    }

    @Test
    fun `a refusal ends the pairing even when that cannot be written`() = runBlocking {
        server.refusal = 401
        store.faults[2] = FakeStore.Fault.BEFORE
        val process = Process()
        assertSame(TokenDecision.Revoked, process.check())
        assertNull(process.keeper.record!!.pairing)
        assertEquals("p-1", saved().pairing?.pairingId)
        assertTrue(process.keeper.flush())
        assertNull(saved().pairing)
    }

    @Test
    fun `an unanswered token goes again only after 300 s, even for a rejected access token`() = runBlocking {
        server.losesAnswer = true
        val process = Process()
        assertUses(due, process.check())
        assertEquals(hash0, saved().rotation?.refreshTokenHash)
        server.losesAnswer = false
        holdEnds()
        monotonic--
        assertUses(due, process.check())
        assertSame(TokenDecision.Later, process.check(rejected = true))
        assertEquals(1, server.requests.size)
        monotonic++
        assertUses(rotated.copy(accessToken = "synthetic-a2", refreshToken = "synthetic-r2", accessTokenSavedAt = wall), process.check(rejected = true))
        assertNull(saved().rotation)
    }

    @Test
    fun `an unused token leaves no journal, and a rejected access token may try again at once`() = runBlocking {
        val process = Process()
        for (status in listOf(0, 307, 400, 429, 503)) {
            server.refusal = status
            assertSame("$status", TokenDecision.Later, process.check(rejected = true))
            assertEquals("$status", paired, saved())
        }
        assertEquals(5, server.requests.size)
        assertUses(due, process.check())
        assertEquals("a due one waits", 5, server.requests.size)
        monotonic += TokenRotator.RETRY_MS
        assertUses(due, process.check())
        assertEquals(6, server.requests.size)
    }

    @Test
    fun `an unused token keeps the journal of an earlier rotation`() = runBlocking {
        val before = paired.copy(rotation = RotationJournal(hash0, 5))
        store.saved = before.encode()
        server.refusal = 503
        assertSame(TokenDecision.Later, Process().check(rejected = true))
        assertEquals(before, saved())
        assertEquals(1, server.requests.size)
    }

    @Test
    fun `without a journal nothing is sent`() = runBlocking {
        store.faults[1] = FakeStore.Fault.BEFORE
        assertUses(due, Process().check())
        assertEquals(0, server.requests.size)
        assertEquals(paired, saved())
    }

    @Test
    fun `a rotated pair is written four times over 2 seconds, and used although none succeeds`() = runTest {
        for (fault in FakeStore.Fault.values()) {
            store.saved = paired.encode()
            store.readable = true
            store.beforeWrite = {}
            server.beforeAnswer = {}
            server.generation = 0
            server.requests.clear()
            failSaves(fault)
            // Not even a look at the store works, so a write that landed is not known.
            server.beforeAnswer = { store.readable = false }
            val process = process()
            val writes = mutableListOf<Long>()
            val start = currentTime
            store.beforeWrite = { writes += currentTime - start }
            assertUses(rotated, process.check(rejected = true))
            assertEquals("the journal, then the pair", listOf(0L, 0, 100, 500, 2_000), writes)
            assertTrue(process.keeper.unsaved.value)
            val left = if (fault == FakeStore.Fault.AFTER) rotated else due
            assertEquals(left, saved().pairing)

            assertUses(rotated, process.check())
            assertEquals("the old token does not go again", listOf("synthetic-r0"), server.requests)
            store.readable = true
            assertEquals("synthetic-a2", (process.check(rejected = true) as TokenDecision.Use).pairing.accessToken)
            assertEquals(listOf("synthetic-r0", "synthetic-r1"), server.requests)
            assertEquals("synthetic-r2", saved().pairing?.refreshToken)
        }
    }

    @Test
    fun `an unsaved pair is not rotated on before the store has it`() = runTest {
        failSaves(FakeStore.Fault.BEFORE)
        val process = process()
        process.check()
        store.faults[store.writes + 1] = FakeStore.Fault.BEFORE
        assertSame(TokenDecision.Later, process.check(rejected = true))
        assertEquals(1, server.requests.size)
        server.beforeAnswer = { assertEquals("synthetic-r1", saved().pairing?.refreshToken) }
        assertTrue(process.check(rejected = true) is TokenDecision.Use)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun `an unpair while a rotated pair is being saved holds`() = runTest {
        failSaves(FakeStore.Fault.BEFORE)
        val process = process()
        store.beforeWrite = { if (store.writes == 2) launch { process.keeper.endPairing("p-1") } }
        assertSame(TokenDecision.Replaced, process.check())
        assertNull(process.keeper.record!!.pairing)
    }

    @Test
    fun `a token that may have been taken goes again only for a rejected access token`() = runBlocking {
        val process = Process()
        for (attempt in 1..3) {
            server.refusal = 503
            assertUses(due, process.check())
            assertEquals("an unused one does", attempt, server.requests.size)
            holdEnds()
        }
        server.refusal = null
        server.losesAnswer = true
        assertTrue(process.rotator.isDue(due))
        assertUses(due, process.check())
        repeat(3) {
            holdEnds()
            assertUses(due, process.check())
        }
        assertUses(due, Process().check())
        assertFalse(Process().rotator.isDue(due))
        assertEquals("one was lost", 4, server.requests.size)
        server.losesAnswer = false
        assertEquals("synthetic-a2", (process.check(rejected = true) as TokenDecision.Use).pairing.accessToken)
    }

    @Test
    fun `nothing is spent unless the API took the access token or rejected it`() = runBlocking {
        val process = Process()
        for (status in listOf(null, 0, 199, 307, 400, 403, 404, 429, 500, 503, 504)) {
            assertUses(due, process.rotator.check(due, status))
            holdEnds()
        }
        assertEquals(0, server.requests.size + store.writes)
        assertTrue(process.check() is TokenDecision.Use)
        assertEquals(1, server.requests.size)
    }

    @Test
    fun `tokens that cannot be kept count as no answer`() = runBlocking {
        var requests = 0
        val process = Process()
        val rotator = TokenRotator(
            process.keeper, { _, _, _, _ -> requests++; RefreshAnswer(TokenPair("synthetic-a1", "\ud800"), 200) },
            monotonicMillis = { monotonic }, wallSeconds = { wall },
        )
        repeat(2) { assertSame(TokenDecision.Later, rotator.check(due, 401)) }
        assertEquals("nor does the old one go again at once", 1, requests)
        assertEquals(paired.copy(rotation = RotationJournal(hash0, wall)), saved())
    }

    @Test
    fun `the hold counts from the end of the attempt`() = runBlocking {
        server.losesAnswer = true
        server.beforeAnswer = { monotonic += 40_000; wall += 40 }
        val process = Process()
        process.check(rejected = true)
        monotonic += TokenRotator.RETRY_MS - 1
        wall += TokenRotator.RETRY_MS / 1000 - 1
        assertSame(TokenDecision.Later, process.check(rejected = true))
        assertEquals(1, server.requests.size)
        monotonic++
        process.check(rejected = true)
        assertEquals(2, server.requests.size)
    }

    @Test
    fun `after a cut at any write the next start has a pairing the server takes`() = runBlocking {
        class Cut(val write: Int, val fault: FakeStore.Fault, val left: GadgetRecord, val sent: Int)

        val start = wall
        val journaled = paired.copy(rotation = RotationJournal(hash0, wall))
        val cuts = listOf(
            Cut(1, FakeStore.Fault.BEFORE, paired, 0),
            Cut(1, FakeStore.Fault.AFTER, journaled, 0),
            Cut(2, FakeStore.Fault.BEFORE, journaled, 1),
            Cut(2, FakeStore.Fault.AFTER, paired.copy(pairing = rotated), 1),
        )
        for (cut in cuts) {
            wall = start
            store.saved = paired.encode()
            store.writes = 0
            store.faults.clear()
            store.faults[cut.write] = cut.fault
            store.cutsPower = true
            server.generation = 0
            server.requests.clear()
            Process().check()
            val name = "write ${cut.write} ${cut.fault}"
            assertEquals(name, cut.left, saved())
            assertEquals(name, cut.sent, server.requests.size)

            store.off = false
            store.faults.clear()
            if (cut.left == journaled) {
                assertSame(name, TokenDecision.Later, Process().check(rejected = true))
                assertEquals(name, cut.sent, server.requests.size)
                wall += TokenRotator.RETRY_MS / 1000
            }
            val next = Process()
            val decision = next.check(rejected = true) as TokenDecision.Use
            assertEquals(name, "synthetic-a${server.generation}", decision.pairing.accessToken)
            assertEquals(name, cut.sent + 1, server.requests.size)
            assertEquals(name, paired.copy(pairing = decision.pairing), saved())
        }
    }

    @Test
    fun `two rotations cut in a row can cost the pairing`() = runBlocking {
        server.generation = 2
        store.saved = paired.copy(rotation = RotationJournal(hash0, 5)).encode()
        assertSame(TokenDecision.Revoked, Process().check(rejected = true))
        assertNull(saved().pairing)
        assertTrue(logged.any { "cut short" in it })
    }

    @Test
    fun `a pairing made or ended meanwhile is left alone, whatever the answer`() = runBlocking {
        val credentials = SetupCredentials("synthetic-new", "synthetic-r7", "New", "", "", "", null)
        for (refused in listOf(false, true)) {
            for (repaired in listOf(false, true)) {
                store.saved = paired.encode()
                server.generation = if (refused) 5 else 0
                val process = Process()
                val change: suspend () -> Unit = {
                    if (repaired) process.keeper.savePairing(credentials, "p-1", "gadget-abcdef", null, wall)
                    else process.keeper.endPairing("p-1")
                }
                // A refusal is not held up by the server's hook, so there the change comes between two reads.
                server.beforeAnswer = change
                val api = TokenRefresher { token, id, url, sdk -> if (refused) change(); server.refresh(token, id, url, sdk) }
                val rotator = TokenRotator(process.keeper, api, wallSeconds = { wall })
                assertSame(TokenDecision.Replaced, rotator.check(due, 200))
                assertEquals(if (repaired) "synthetic-r7" else null, saved().pairing?.refreshToken)
                assertNull(saved().rotation)
                val sent = server.requests.size
                assertSame("asked for a pairing that is gone", TokenDecision.Replaced, rotator.check(due, 401))
                assertEquals(sent, server.requests.size)
            }
        }
    }

    @Test
    fun `a cancelled caller does not stop the rotation, and a stop waits for it`() = runBlocking {
        val arrived = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        server.beforeAnswer = { arrived.complete(Unit); release.await() }
        val process = Process()
        assertTrue("nothing under way", process.rotator.awaitIdle())
        val caller = launch(Dispatchers.Default) { process.check() }
        arrived.await()
        caller.cancelAndJoin()
        assertFalse(process.rotator.awaitIdle(20))
        assertEquals(due, saved().pairing)
        release.complete(Unit)
        assertTrue(process.rotator.awaitIdle())
        assertEquals(rotated, saved().pairing)
    }

    @Test
    fun `callers at the same time share one request`() = runBlocking {
        val release = CompletableDeferred<Unit>()
        server.beforeAnswer = { release.await() }
        val process = Process()
        val calls = List(5) { async(start = CoroutineStart.UNDISPATCHED) { process.rotator.check(due, if (it > 0) 401 else 200) } }
        release.complete(Unit)
        calls.awaitAll().forEach { assertUses(rotated, it) }
        assertEquals(1, server.requests.size)
    }

    @Test
    fun `an exception from the client counts as no answer and is not quoted`() = runBlocking {
        val process = Process()
        val rotator = TokenRotator(process.keeper, { _, _, _, _ -> throw IOException("synthetic-r0") }, wallSeconds = { wall }, log = { logged += it })
        assertSame(TokenDecision.Later, rotator.check(due, 401))
        assertEquals(hash0, saved().rotation?.refreshTokenHash)
        assertTrue(logged.any { "IOException" in it })
        assertFalse(logged.any { "synthetic" in it })
    }

    @Test
    fun `a restart does not shorten the hold, and each attempt starts it anew`() = runBlocking {
        server.losesAnswer = true
        val started = wall
        Process().check()
        for (attempt in 1..2) {
            wall = started + attempt * 300 - 1
            assertSame(TokenDecision.Later, Process().check(rejected = true))
            assertUses(due, Process().check())
            assertEquals(attempt, server.requests.size)
            wall++
            server.generation = 0 // The server's own limit is another test's.
            Process().check(rejected = true)
            assertEquals(attempt + 1, server.requests.size)
            assertEquals(RotationJournal(hash0, wall), saved().rotation)
        }
    }

    @Test
    fun `a journal of another token or from far in the future holds nothing off`() = runBlocking {
        for (journal in listOf(RotationJournal("00ff", wall), RotationJournal(hash0, wall + 300))) {
            store.saved = paired.copy(rotation = journal).encode()
            server.generation = 0
            assertUses(rotated, Process().check(rejected = true))
        }
        val sent = server.requests.size
        for (ahead in listOf(1, 299)) {
            store.saved = paired.copy(rotation = RotationJournal(hash0, wall + ahead)).encode()
            assertSame("the clock was set back a little", TokenDecision.Later, Process().check(rejected = true))
        }
        assertEquals(sent, server.requests.size)
    }

    @Test
    fun `an Error counts as no answer`() = runBlocking {
        var requests = 0
        val process = Process()
        val rotator = TokenRotator(
            process.keeper, { _, _, _, _ -> requests++; throw StackOverflowError() },
            monotonicMillis = { monotonic }, wallSeconds = { wall },
        )
        assertSame(TokenDecision.Later, rotator.check(due, 401))
        wall += 300
        assertSame(TokenDecision.Later, rotator.check(due, 401))
        assertEquals("held off by this process too", 1, requests)
        monotonic += TokenRotator.RETRY_MS
        rotator.check(due, 401)
        assertEquals(2, requests)
    }

    @Test
    fun `a rotated pair is written again when the store fails for a moment`() = runBlocking {
        for (fault in FakeStore.Fault.values()) {
            store.saved = paired.encode()
            store.writes = 0
            store.faults[2] = fault
            server.generation = 0
            val process = Process()
            // The check of the failed write fails too, so its outcome is unknown.
            server.beforeAnswer = { store.failingReads = 1 }
            assertUses(rotated, process.check(rejected = true))
            assertEquals(paired.copy(pairing = rotated), saved())
            assertEquals(process.keeper.record, saved())
        }
    }

    @Test
    fun `a rotation of another token is not joined`() = runBlocking {
        val arrived = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val process = Process()
        val rotator = TokenRotator(
            process.keeper,
            { token, _, _, _ ->
                if (token == "synthetic-r0") {
                    arrived.complete(Unit)
                    release.await()
                }
                RefreshAnswer(TokenPair("a-after-$token", "r-after-$token"), 200)
            },
            wallSeconds = { wall },
        )
        val first = async { rotator.check(due, 200) }
        arrived.await()
        val credentials = SetupCredentials("synthetic-new", "synthetic-r7", "New", "", "", "", null)
        assertTrue(process.keeper.savePairing(credentials, "p-1", "gadget-abcdef", null, wall))
        val second = async { rotator.check(process.pairing, 401) }
        val decision = withTimeoutOrNull(10_000) { second.await() }
        release.complete(Unit)
        assertEquals("a-after-synthetic-r7", (decision as TokenDecision.Use).pairing.accessToken)
        assertSame(TokenDecision.Replaced, first.await())
    }
}
