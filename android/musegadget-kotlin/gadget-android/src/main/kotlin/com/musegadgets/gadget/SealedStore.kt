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
import android.os.UserManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.security.KeyStore
import java.security.KeyStoreException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The app's state belongs to another process, or to another store in this one, until that one closes or ends. */
internal class StoreInUseException :
    IllegalStateException("the gadget's state is in use, by another process or another store in this one")

/**
 * The record in `no_backup/musegadget/state`, sealed with a key that does not leave this device's Keystore. The file is
 * a version byte, the nonce, and the AES-256-GCM ciphertext with its tag; the version is authenticated too.
 *
 * Only "no such file" and "no such key" count as no record. Every other failure means a fault that may pass: of files
 * an [IOException], and from Keystore whatever it throws, also about a key that is there and that it will not use.
 *
 * One call runs at a time, and [close] waits for it: the next owner must not find a write of this one still going on.
 */
internal class SealedStore private constructor(
    private val directory: File,
    private val lock: OwnerLock,
    private val keys: StateKeys,
    packageName: String,
    private val log: (String) -> Unit,
    private val reached: (Step) -> Unit,
) : StateStore, Closeable {
    /** What has just been done. The tests cut a change short there. */
    enum class Step { STALE_FILE_REMOVED, KEY_MADE, WRITTEN, SYNCED, RENAMED, KEY_DELETED }

    private val file = File(directory, "state")
    private val unfinished = File(directory, "state.new")

    // Apps that share a user id share their Keystore keys.
    private val alias = "$packageName.musegadget.state"
    private val probeAlias = "$packageName.musegadget.probe"

    override fun read(): ByteArray? = whileOwned {
        // Both ways without a record are a new install to the caller. Only the log tells them apart.
        val sealed = readFile(file)
        if (sealed == null) {
            log("there is no saved state")
            return@whileOwned null
        }
        val key = findKey()
        if (key == null) {
            log("the key of the saved state is gone")
            return@whileOwned null
        }
        unseal(sealed, key)
    }

    private fun unseal(sealed: ByteArray, key: SecretKey): ByteArray {
        if (sealed.size < HEADER_BYTES + TAG_BYTES || sealed[0] != VERSION) throw DamagedRecordException()
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(8 * TAG_BYTES, sealed, 1, NONCE_BYTES))
        cipher.updateAAD(ASSOCIATED)
        return try {
            cipher.finish(sealed, HEADER_BYTES)
        } catch (_: AEADBadTagException) {
            throw DamagedRecordException()
        }
    }

    override fun write(record: ByteArray) = whileOwned {
        val key = findKey() ?: newKey()
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(ASSOCIATED)
        val sealed = cipher.finish(record, 0)
        check(cipher.iv.size == NONCE_BYTES)
        FileOutputStream(unfinished).use {
            it.write(byteArrayOf(VERSION) + cipher.iv + sealed)
            reached(Step.WRITTEN)
            it.fd.sync()
        }
        reached(Step.SYNCED)
        if (!holds(unfinished, key, record)) throw IOException("the new record does not open again")
        Os.rename(unfinished.path, file.path)
        reached(Step.RENAMED)
        syncDirectory(directory)
    }

    /** Not every fault of a Keystore cipher is an error: see [finish]. */
    private fun holds(sealed: File, key: SecretKey, record: ByteArray): Boolean = try {
        readFile(sealed)?.let { unseal(it, key) }.contentEquals(record)
    } catch (_: DamagedRecordException) {
        false
    }

    /** The key goes first: without it, whatever is left of the files opens nowhere. */
    override fun erase() = whileOwned {
        keys.delete(alias)
        reached(Step.KEY_DELETED)
        remove(file)
        remove(unfinished)
        syncDirectory(directory)
    }

    /** Lets another process, or another store in this one, own the record. Waits for a call in progress. */
    override fun close() = synchronized(this) { lock.close() }

    private fun <T> whileOwned(call: () -> T): T = synchronized(this) {
        lock.check()
        withIOExceptions(call)
    }

    /**
     * The key, or null if there is none. Up to Android 11 Keystore also says "no such key" when its service does not
     * answer. So with a file at stake that counts only if a second key, made for this, is found right before and right
     * after, and that a few times, as the service may come and go.
     */
    private fun findKey(): SecretKey? {
        keys.find(alias)?.let { return it }
        if (!isThere(file)) return null
        keys.make(probeAlias)
        try {
            repeat(PROBE_ROUNDS) { round ->
                if (round > 0) Thread.sleep(PROBE_PAUSE_MILLIS)
                findProbe()
                keys.find(alias)?.let { return it }
                findProbe()
            }
        } finally {
            // One that stays is replaced by the next.
            runCatching { keys.delete(probeAlias) }
        }
        return null
    }

    private fun findProbe() {
        keys.find(probeAlias) ?: throw KeyStoreException("Keystore does not find the key it just made")
    }

    /** Called only if there is no key. A file from a lost key must go first, or it would pass for a damaged one. */
    private fun newKey(): SecretKey {
        if (isThere(file)) {
            remove(file)
            syncDirectory(directory)
        }
        reached(Step.STALE_FILE_REMOVED)
        return keys.make(alias).also { reached(Step.KEY_MADE) }
    }

    private fun readFile(file: File): ByteArray? {
        val descriptor = unlessMissing { Os.open(file.path, OsConstants.O_RDONLY, 0) } ?: return null
        return try {
            FileInputStream(descriptor).readBytes()
        } finally {
            Os.close(descriptor)
        }
    }

    companion object {
        private const val PROBE_ROUNDS = 3
        private const val PROBE_PAUSE_MILLIS = 100L
        private const val CIPHER = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 1
        private const val NONCE_BYTES = 12
        private const val HEADER_BYTES = 1 + NONCE_BYTES
        private const val TAG_BYTES = 16
        private const val PIECE_BYTES = 16 * 1024
        private val ASSOCIATED = "musegadget state".toByteArray() + VERSION

        /**
         * Takes the store of this app for this process, until [close] or the process ends. Throws [StoreInUseException]
         * if it is taken, and [IOException] if the app's storage cannot be used, as before the device is first unlocked
         * after a restart: files that are there then look missing.
         *
         * Not for the main thread: while another process has the store, this waits up to two seconds for it to end.
         */
        fun open(
            context: Context, keys: StateKeys = AndroidStateKeys, log: (String) -> Unit = {}, reached: (Step) -> Unit = {},
        ): SealedStore {
            val app = context.applicationContext ?: context
            if (!app.getSystemService(UserManager::class.java).isUserUnlocked) throw IOException("the device is locked")
            val parent = app.noBackupFilesDir
            dropStaleNotes(app.dataDir, log)
            val directory = File(parent, "musegadget")
            if (directory.mkdir()) withIOExceptions { syncDirectory(parent) }
            if (!directory.isDirectory) throw IOException("the directory for the state cannot be made")
            return SealedStore(directory, OwnerLock(File(directory, "lock")), keys, app.packageName, log, reached)
        }

        /**
         * Keeps the next update of the app from deleting the record.
         *
         * Android notes the inodes of `cache` and `code_cache` on the app's [data] directory, and an update empties
         * whatever has the one of `code_cache`. Clearing the app's data frees both inodes but leaves the notes, until
         * the next update or restart. If `no_backup` gets such an inode meanwhile, the update empties that. Without a
         * note Android goes by the name.
         */
        private fun dropStaleNotes(data: File, log: (String) -> Unit) {
            for (name in listOf("cache", "code_cache")) {
                val note = "user.inode_$name"
                try {
                    val noted = ByteBuffer.wrap(Os.getxattr(data.path, note)).order(ByteOrder.nativeOrder())
                    val inode = unlessMissing { Os.stat(File(data, name).path) }?.st_ino
                    if (noted.remaining() == Long.SIZE_BYTES && noted.long == inode) continue
                    Os.removexattr(data.path, note)
                    log("Android's stale note of where $name is was removed")
                } catch (error: ErrnoException) {
                    // The store works without this.
                    if (error.errno == OsConstants.ENODATA) continue
                    log("Android's note of where $name is cannot be checked: ${OsConstants.errnoName(error.errno)}")
                }
            }
        }

        /**
         * `doFinal` of [data] from [start] on. Given 128 KiB at once, Android 8.1's Keystore leaves out a part and says
         * nothing.
         */
        private fun Cipher.finish(data: ByteArray, start: Int): ByteArray {
            val result = ByteArrayOutputStream()
            for (at in start until data.size step PIECE_BYTES) {
                update(data, at, minOf(PIECE_BYTES, data.size - at))?.let(result::write)
            }
            result.write(doFinal())
            return result.toByteArray()
        }

        private fun isThere(file: File): Boolean = unlessMissing { Os.stat(file.path) } != null

        private fun remove(file: File) {
            unlessMissing { Os.remove(file.path) }
        }

        /** `File` answers "missing" to every error, and only one of them says so. */
        private fun <T : Any> unlessMissing(call: () -> T): T? = try {
            call()
        } catch (error: ErrnoException) {
            if (error.errno != OsConstants.ENOENT) throw error
            null
        }

        private fun <T> withIOExceptions(call: () -> T): T = try {
            call()
        } catch (error: ErrnoException) {
            throw IOException("a file of the state cannot be used: ${OsConstants.errnoName(error.errno)}")
        }

        private fun syncDirectory(directory: File) {
            val descriptor = Os.open(directory.path, OsConstants.O_RDONLY, 0)
            try {
                Os.fsync(descriptor)
            } finally {
                Os.close(descriptor)
            }
        }
    }
}

/** Held by one store at a time. The system lets go of it when the process ends, however it ends. */
private class OwnerLock(file: File) : Closeable {
    private val path = file.canonicalPath
    private val channel: FileChannel
    private var held = true

    init {
        // Asked first: closing a second channel would drop the first one's lock with it.
        synchronized(paths) { if (!paths.add(path)) throw StoreInUseException() }
        var opened: FileChannel? = null
        try {
            opened = RandomAccessFile(file, "rw").channel
            opened.lockSoon()
            channel = opened
        } catch (error: Throwable) {
            opened?.close()
            synchronized(paths) { paths.remove(path) }
            throw error
        }
    }

    /** The lock of a process that was killed is free only a moment later, when the app may already run again. */
    private fun FileChannel.lockSoon() {
        repeat(ATTEMPTS) {
            if (tryLock() != null) return
            Thread.sleep(PAUSE_MILLIS)
        }
        throw StoreInUseException()
    }

    fun check() = synchronized(paths) { check(held) { "the state store is closed" } }

    override fun close(): Unit = synchronized(paths) {
        if (!held) return
        held = false
        channel.close()
        paths.remove(path)
    }

    private companion object {
        const val ATTEMPTS = 40
        const val PAUSE_MILLIS = 50L
        val paths = mutableSetOf<String>()
    }
}

/** The keys that seal the record, by alias. */
internal interface StateKeys {
    /** Null if there is none, but also at some faults: see [SealedStore.findKey]. */
    fun find(alias: String): SecretKey?

    /** Replaces a key of that name. */
    fun make(alias: String): SecretKey

    fun delete(alias: String)
}

internal object AndroidStateKeys : StateKeys {
    private const val PROVIDER = "AndroidKeyStore"

    /** Loaded for each call: on older Android an instance does not outlive a restart of the Keystore service. */
    private fun keystore() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun find(alias: String): SecretKey? = keystore().getKey(alias, null) as SecretKey?

    override fun make(alias: String): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(spec) }.generateKey()
    }

    override fun delete(alias: String) = keystore().deleteEntry(alias)
}
