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
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.SecretKey
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

/** The store on the device's own Keystore and file system. */
class SealedStoreTest {
    @get:Rule
    val deadline: Timeout = Timeout.seconds(120)

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val directory = File(context.noBackupFilesDir, "musegadget")
    private val file = File(directory, "state")
    private val old = "synthetic-a0".toByteArray()
    private val new = "synthetic-a1, and longer".toByteArray()
    private val alias = "${context.packageName}.musegadget.state"
    private val probeAlias = "${context.packageName}.musegadget.probe"

    /** The process ends here, as far as the store can tell. */
    private class Cut : Error()

    private fun <T> store(
        keys: StateKeys = AndroidStateKeys, cut: SealedStore.Step? = null, use: (SealedStore) -> T,
    ): T = SealedStore.open(context, keys) { if (it == cut) throw Cut() }.use(use)

    private fun read(keys: StateKeys = AndroidStateKeys) = store(keys) { it.read() }

    private fun write(record: ByteArray) = store { it.write(record) }

    private fun aliases() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()

    /** Those that a test holds itself. */
    private val held = mutableListOf<SealedStore>()

    private fun open() = SealedStore.open(context).also { held += it }

    @Before
    @After
    fun clean() {
        held.forEach(SealedStore::close)
        store { it.erase() }
    }

    @Test
    fun givesBackWhatWasWrittenLast() {
        // Around the sizes at which Keystore ciphers cut their input.
        val large = listOf(16_384, 16_385, 65_536, 131_072, 300_000).map { size -> ByteArray(size) { i -> i.toByte() } }
        store {
            assertNull(it.read())
            for (record in listOf(old, new, byteArrayOf()) + large + listOf(old)) {
                it.write(record)
                assertArrayEquals(record, it.read())
            }
        }
        assertArrayEquals(old, read())
    }

    @Test
    fun theFileShowsNothingAndTheKeyStaysInKeystore() {
        write(old)
        val first = file.readBytes()
        assertEquals(1 + 12 + old.size + 16, first.size)
        assertFalse(String(first, Charsets.ISO_8859_1).contains("synthetic"))
        write(old)
        assertNotEquals(first.drop(1).take(12), file.readBytes().drop(1).take(12))
        assertEquals(listOf(alias), aliases())
        assertNull(checkNotNull(AndroidStateKeys.find(alias)).encoded)
    }

    @Test
    fun aDamagedFileIsNeverANewInstall() {
        write(old)
        val good = file.readBytes()
        val flipped = good.indices.map { at -> good.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() } }
        val cut = listOf(0, 1, 12, 13, 28, good.size - 1).map(good::copyOf)
        for (bad in flipped + cut + listOf(good + 0)) {
            file.writeBytes(bad)
            assertThrows(DamagedRecordException::class.java) { read() }
        }
        file.writeBytes(good)
        assertArrayEquals(old, read())
    }

    @Test
    fun withoutItsKeyTheFileIsNoRecord() {
        write(old)
        AndroidStateKeys.delete(alias)
        assertNull(read())
        assertEquals("the second key is gone again", emptyList<String>(), aliases())
        write(new)
        assertArrayEquals(new, read())
    }

    @Test
    fun theLogTellsAMissingFileFromAMissingKey() {
        val logged = mutableListOf<String>()
        fun read() = SealedStore.open(context, log = { logged += it }).use { it.read() }
        assertNull(read())
        write(old)
        assertArrayEquals(old, read())
        AndroidStateKeys.delete(alias)
        assertNull(read())
        assertEquals(listOf("there is no saved state", "the key of the saved state is gone"), logged)
    }

    /** An update of the app empties the directory whose inode is noted as that of `code_cache`. */
    @Test
    fun anUpdateDoesNotTakeTheRecordForACache() {
        val data = context.dataDir.path
        fun note(name: String) = try {
            ByteBuffer.wrap(Os.getxattr(data, "user.inode_$name")).order(ByteOrder.nativeOrder()).long
        } catch (error: ErrnoException) {
            if (error.errno != OsConstants.ENODATA) throw error
            null
        }
        fun note(name: String, directory: File) {
            val inode = ByteBuffer.allocate(8).order(ByteOrder.nativeOrder()).putLong(Os.stat(directory.path).st_ino)
            Os.setxattr(data, "user.inode_$name", inode.array(), 0)
        }
        val right = mapOf("cache" to context.cacheDir, "code_cache" to context.codeCacheDir)
        try {
            for (name in right.keys) {
                right.forEach { (each, directory) -> note(each, directory) }
                note(name, context.noBackupFilesDir)
                write(old)
                for ((each, directory) in right) {
                    assertEquals(each, if (each == name) null else Os.stat(directory.path).st_ino, note(each))
                }
            }
        } finally {
            right.forEach { (each, directory) -> note(each, directory) }
        }
        assertArrayEquals(old, read())
    }

    @Test
    fun aCutWriteLeavesTheOldRecordOrTheNew() {
        val steps = listOf(SealedStore.Step.WRITTEN to old, SealedStore.Step.SYNCED to old, SealedStore.Step.RENAMED to new)
        for ((step, left) in steps) {
            write(old)
            store(cut = step) { assertThrows(Cut::class.java) { it.write(new) } }
            assertArrayEquals("$step", left, read())
        }
        write(old)
        assertArrayEquals("what a cut write left is not in the way", old, read())
    }

    @Test
    fun aCutFirstWriteOverAFileOfAnotherInstallIsNotDamage() {
        val steps = listOf(
            SealedStore.Step.STALE_FILE_REMOVED to null, SealedStore.Step.KEY_MADE to null,
            SealedStore.Step.WRITTEN to null, SealedStore.Step.SYNCED to null, SealedStore.Step.RENAMED to new,
        )
        for ((step, left) in steps) {
            write(old)
            AndroidStateKeys.delete(alias)
            store(cut = step) { assertThrows(Cut::class.java) { it.write(new) } }
            assertArrayEquals("$step", left, read())
            write(old)
            assertArrayEquals("$step", old, read())
        }
    }

    @Test
    fun erasingLeavesNothingToRead() {
        write(old)
        store(cut = SealedStore.Step.WRITTEN) { assertThrows(Cut::class.java) { it.write(new) } }
        store(cut = SealedStore.Step.KEY_DELETED) { assertThrows(Cut::class.java) { it.erase() } }
        assertNull(read())
        store { it.erase() }
        assertEquals(listOf("lock"), directory.list()?.toList())
        assertEquals(emptyList<String>(), aliases())

        write(old)
        val failing = object : StateKeys by AndroidStateKeys {
            override fun delete(alias: String) = throw ProviderException()
        }
        store(failing) { assertThrows(ProviderException::class.java) { it.erase() } }
        assertArrayEquals("an erase that failed at once has erased nothing", old, read())
    }

    /** Up to Android 11 "no such key" is also the answer when Keystore cannot be reached. */
    private class Forgetful(val works: Boolean = true, val misses: (Int) -> Boolean) : StateKeys by AndroidStateKeys {
        val made = mutableListOf<String>()
        var asked = 0

        override fun find(alias: String): SecretKey? = if (misses(asked++)) null else AndroidStateKeys.find(alias)

        override fun make(alias: String): SecretKey {
            if (!works) throw ProviderException()
            made += alias
            return AndroidStateKeys.make(alias)
        }
    }

    @Test
    fun aKeystoreThatDoesNotAnswerIsNotAMissingKey() {
        write(old)
        store(Forgetful(works = false) { true }) {
            assertThrows(ProviderException::class.java) { it.read() }
            assertThrows(ProviderException::class.java) { it.write(new) }
        }
        // It makes keys and finds none, not even those.
        store(Forgetful { true }) {
            assertThrows(KeyStoreException::class.java) { it.read() }
            assertThrows(KeyStoreException::class.java) { it.write(new) }
        }
        assertArrayEquals(old, read())

        val back = Forgetful { it == 0 }
        assertArrayEquals(old, read(back))
        back.asked = 0
        store(back) { it.write(new) }
        assertEquals("the key itself is not made again", listOf(probeAlias), back.made.distinct())
        assertArrayEquals(new, read())
    }

    /** The questions go: the key, then in each round the probe, the key, and the probe. */
    @Test
    fun aKeystoreThatComesAndGoesIsNotAMissingKey() {
        val missed = listOf(setOf(0, 1), setOf(0, 1, 2), setOf(0, 2), setOf(0, 2, 5), setOf(0, 2, 3))
        for (misses in missed) {
            write(old)
            val reading = Forgetful { it in misses }
            val found = try {
                read(reading)
            } catch (_: KeyStoreException) {
                old
            }
            assertArrayEquals("$misses", old, found)

            val writing = Forgetful { it in misses }
            val left = try {
                store(writing) { it.write(new) }
                new
            } catch (_: KeyStoreException) {
                old
            }
            assertFalse("$misses", alias in writing.made)
            assertArrayEquals("$misses", left, read())
        }
    }

    /** The key is missed every time. The second one is found if [probeFound] of the questions for the key so far. */
    private fun missing(probeFound: (Int) -> Boolean) = object : StateKeys by AndroidStateKeys {
        var askedForKey = 0

        override fun find(alias: String): SecretKey? {
            if (alias == probeAlias) return AndroidStateKeys.find(alias).takeIf { probeFound(askedForKey) }
            askedForKey++
            return null
        }
    }

    @Test
    fun theSecondKeyMustBeFoundBeforeAndAfter() {
        write(old)
        assertThrows("gone in the last round", KeyStoreException::class.java) { read(missing { it < 4 }) }
        assertThrows("back after the key was missed", KeyStoreException::class.java) { read(missing { it > 1 }) }
        assertNull(read(missing { true }))
        assertArrayEquals(old, read())
    }

    @Test
    fun aKeyThatKeystoreWillNotUseIsNotADamagedFile() {
        write(old)
        val unusable = object : StateKeys by AndroidStateKeys {
            override fun find(alias: String) = throw UnrecoverableKeyException()
        }
        assertThrows(UnrecoverableKeyException::class.java) { read(unusable) }

        // Deleted between finding and using it. Then the next read finds none.
        val vanishing = object : StateKeys by AndroidStateKeys {
            override fun find(alias: String) = AndroidStateKeys.find(alias).also { AndroidStateKeys.delete(alias) }
        }
        val error = assertThrows(Exception::class.java) { read(vanishing) }
        assertFalse(error.toString(), error is DamagedRecordException)
        assertNull(read())
    }

    @Test
    fun aFileThatCannotBeReachedIsNotAMissingFile() {
        write(old)
        store {
            Os.chmod(directory.path, 0)
            try {
                for (use in listOf({ it.read() }, { it.write(new) }, { it.erase() })) {
                    assertThrows(IOException::class.java) { use() }
                }
            } finally {
                Os.chmod(directory.path, 448) // 0700
            }
        }
        assertNull("the key went first", read())
    }

    @Test
    fun aWriteThatFailsKeepsTheOldRecord() {
        write(old)
        val unfinished = File(directory, "state.new")
        assertTrue(unfinished.mkdir())
        assertThrows(IOException::class.java) { write(new) }
        assertArrayEquals(old, read())
        assertTrue(unfinished.delete())

        // No error, but not what was to be written: a changed byte, a lost end, and another record, well sealed.
        val faults = listOf<(ByteArray) -> ByteArray>(
            { sealed -> sealed.also { it[20] = (it[20].toInt() xor 1).toByte() } },
            { sealed -> sealed.copyOf(sealed.size - 1) },
            { file.readBytes() },
        )
        for (fault in faults) {
            val faulty = SealedStore.open(context) {
                if (it == SealedStore.Step.WRITTEN) unfinished.writeBytes(fault(unfinished.readBytes()))
            }
            val error = faulty.use { assertThrows(IOException::class.java) { it.write(new) } }
            assertFalse("the record itself is not damaged", error is DamagedRecordException)
            assertArrayEquals(old, read())
        }
        write(new)
        assertArrayEquals(new, read())
    }

    /** What two writes at once would do: the next owner's record is replaced by one from before it. */
    @Test
    fun closingWaitsForTheWriteInProgress() {
        write(old)
        val before = file.readBytes()
        val paused = CountDownLatch(1)
        val goOn = CountDownLatch(1)
        val first = SealedStore.open(context) {
            if (it == SealedStore.Step.SYNCED) {
                paused.countDown()
                goOn.await(30, TimeUnit.SECONDS)
            }
        }
        val writing = thread { first.write(new) }
        assertTrue(paused.await(30, TimeUnit.SECONDS))
        val closing = thread { first.close() }
        try {
            closing.join(500)
            assertTrue("it waits", closing.isAlive)
            assertThrows(StoreInUseException::class.java) { open() }
            assertArrayEquals("not yet in place", before, file.readBytes())
        } finally {
            goOn.countDown()
            writing.join()
            closing.join()
        }
        store {
            assertArrayEquals(new, it.read())
            it.write(old)
        }
        assertArrayEquals(old, read())
    }

    @Test
    fun oneCallAtATime() {
        write(old)
        val uses = listOf<(SealedStore) -> Unit>({ it.read() }, { it.write(old) }, { it.erase() })
        for (use in uses) {
            val paused = CountDownLatch(1)
            val goOn = CountDownLatch(1)
            var pauses = 1
            SealedStore.open(context) {
                if (it == SealedStore.Step.SYNCED && pauses-- > 0) {
                    paused.countDown()
                    goOn.await(30, TimeUnit.SECONDS)
                }
            }.use { shared ->
                val writing = thread { shared.write(new) }
                assertTrue(paused.await(30, TimeUnit.SECONDS))
                val second = thread { use(shared) }
                second.join(300)
                val waited = second.isAlive
                goOn.countDown()
                writing.join()
                second.join()
                assertTrue("it waits", waited)
            }
        }
    }

    @Test
    fun oneOwnerAtATime() {
        val first = open()
        assertThrows(StoreInUseException::class.java) { open() }
        OtherProcess.Handle(context).use { other ->
            assertTrue("the lock outlives a refused second owner", other.call("isTaken").getBoolean("taken"))
            first.close()
            first.close()
            assertThrows(IllegalStateException::class.java) { first.read() }
            assertThrows(IllegalStateException::class.java) { first.write(old) }
            assertThrows(IllegalStateException::class.java) { first.erase() }
            other.call("open")
            assertThrows(StoreInUseException::class.java) { open() }
        }
        assertNull(read())
    }

    @Test
    fun openingWaitsAMomentForAnOwnerThatIsGoing() {
        OtherProcess.Handle(context).use { other ->
            other.call("write", old)
            other.call("closeSoon")
            assertArrayEquals(old, read())
        }
    }

    @Test
    fun theRecordOutlivesTheProcess() {
        val pids = List(2) { round ->
            OtherProcess.Handle(context).use { other ->
                val before = other.call("read").getByteArray("record")
                assertArrayEquals(if (round == 0) null else new, before)
                other.call("write", old)
                other.kill()
                store {
                    assertArrayEquals(old, it.read())
                    it.write(new)
                }
                other.pid
            }
        }
        assertEquals("two processes", 2, (pids + android.os.Process.myPid()).distinct().size - 1)
    }

    @Test
    fun aProcessKilledWhileItWritesLeavesAWholeRecord() {
        val found = mutableListOf<ByteArray>()
        repeat(12) { round ->
            OtherProcess.Handle(context).use { other ->
                other.call("write", OtherProcess.RECORDS[0])
                other.call("churn")
                Thread.sleep(40L + 13 * round)
                other.kill()
                found += checkNotNull(store { it.read() })
            }
        }
        assertTrue(found.all { record -> OtherProcess.RECORDS.any(record::contentEquals) })
        assertTrue("it was writing", found.any(OtherProcess.RECORDS[1]::contentEquals))
    }

    private val credentials = SetupCredentials("synthetic-a9", "synthetic-r9", "Sam", "", "https://api.muse.ai", "", "vm-9")

    private suspend fun started(store: SealedStore) = StateKeeper(store).also { it.load() }

    private suspend fun restarted(): StateKeeper {
        held.last().close()
        return started(open())
    }

    @Test
    fun theStateKeeperKeepsAPairingAcrossRestarts() = runBlocking {
        val installed = started(open()).record!!
        var keeper = restarted()
        assertEquals(installed, keeper.record)
        assertTrue(keeper.savePairing(credentials, null, installed.identity.nodeId, null, 5))
        val paired = keeper.record!!
        keeper = restarted()
        assertEquals(paired, keeper.record)
        assertEquals("synthetic-r9", paired.pairing?.refreshToken)
        assertEquals(PairingEnd.ENDED_AND_SAVED, keeper.endPairing(paired.pairing!!.pairingId))
        assertEquals(installed, restarted().record)
    }

    @Test
    fun theStateKeeperEndsDamageByAResetOnly() = runBlocking {
        val installed = started(open()).record!!
        val bytes = file.readBytes()
        file.writeBytes(bytes.also { it[20] = (it[20].toInt() xor 1).toByte() })
        var keeper = restarted()
        assertEquals(StoredState.Unreadable, keeper.state.value)
        assertFalse(keeper.update { it.copy(adapterName = "Tablet") })
        assertArrayEquals("nothing is written over it", bytes, file.readBytes())
        assertTrue(keeper.reset())
        val fresh = keeper.record!!
        assertNotEquals(installed, fresh)
        keeper = restarted()
        assertEquals(fresh, keeper.record)
    }
}
