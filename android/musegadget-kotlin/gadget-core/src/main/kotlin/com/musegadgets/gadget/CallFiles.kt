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
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

/** What became of a [CallFiles.fetch]. */
public sealed class FetchResult {
    /** The whole file came, and has this many bytes. */
    public class Ok internal constructor(public val bytes: Long) : FetchResult()

    /** The VM does not let this gadget read the file (HTTP 403). */
    public object Refused : FetchResult()

    /** [reason] says it in a few English words, for Muse or a log, with nothing of the path or the file in them. */
    public class Failed internal constructor(public val kind: FetchFailure, public val reason: String) : FetchResult()
}

/** Why a [CallFiles.fetch] failed, as far as the gadget can tell. */
public enum class FetchFailure {
    /** The path is empty, too long or not valid text, or has a `..` part. Nothing was asked of Muse. */
    BadPath,

    /** Muse has no such file (HTTP 404). */
    NotFound,

    /** The file is over the `maxBytes` of the call. */
    TooLarge,

    /** The file was replaced while it was fetched. Another fetch gets the new one. */
    Changed,

    /** No answer came in time, or the connection to Muse ended first. Trying again may help. */
    NoAnswer,

    /** Muse answered with another error, or not as the SDK expects. */
    BadAnswer,

    /** The file came, but could not be written to the device. Its storage may be full, or the folder is not there. */
    NotSaved,

    /** The handler has returned, or was stopped at its timeout. */
    CommandOver,
}

/** Sends a GET to the VM for the path, already encoded, and gives the answer or a [LinkRequestException]. */
internal typealias VmGet = suspend (path: String, headers: List<Header>) -> LinkSession.Response

/**
 * Reads files from Muse's storage, for one command. It works until the command's handler returns or is stopped; a fetch
 * still under way then ends.
 *
 * A path is relative to the storage's root, with or without a `/` in front. It is not a URL: `%` and `?` are characters
 * of a name like any other. One with a `..` part, or longer than 4096 bytes, gives [FetchFailure.BadPath].
 */
public class CallFiles internal constructor(
    private val get: VmGet,
    private val log: (String) -> Unit = {},
    private val sync: (FileOutputStream) -> Unit = { it.fd.sync() },
) {
    private val call: CompletableJob = Job()

    /**
     * Writes the file to [into], which stays open. Unless the result is [FetchResult.Ok], part of the file may have been
     * written, but never more than [maxBytes]. Writes on the caller's thread, and throws what [into] throws.
     */
    public suspend fun fetch(path: String, into: OutputStream, maxBytes: Long): FetchResult {
        require(maxBytes >= 0) { "maxBytes is negative" }
        return duringCall { copy(path, into, maxBytes) }
    }

    /**
     * Puts the file at [into], in place of what is there, once all of it came. Until then it is in a temporary file in the
     * same folder, which must exist. Such files that an ended process left there are removed; only one process at a time may
     * fetch into a folder. Writes on the caller's thread. If it cannot, the result is [FetchFailure.NotSaved], and the log
     * names the exception.
     */
    public suspend fun fetch(path: String, into: File, maxBytes: Long): FetchResult {
        require(maxBytes >= 0) { "maxBytes is negative" }
        return duringCall {
            val folder = into.absoluteFile.parentFile
            folder?.list()?.filter { PART.matches(it) && it !in partsUnderWay }?.forEach { File(folder, it).delete() }
            val part = File(folder, "musegadget-${UUID.randomUUID()}.part")
            // Before the file is there, or another fetch could take it for a stale one.
            partsUnderWay += part.name
            try {
                // A failed get() is no IOException, so one here is of the folder.
                val result = FileOutputStream(part).use { out ->
                    copy(path, out, maxBytes).also { if (it is FetchResult.Ok) sync(out) }
                }
                currentCoroutineContext().ensureActive()
                if (result is FetchResult.Ok) {
                    Files.move(part.toPath(), into.toPath(), StandardCopyOption.ATOMIC_MOVE)
                }
                result
            } catch (error: IOException) {
                log("a fetched file was not saved: ${error.javaClass.simpleName}")
                FetchResult.Failed(FetchFailure.NotSaved, "the device could not save the file")
            } finally {
                part.delete()
                partsUnderWay -= part.name
            }
        }
    }

    /** Ends every fetch under way and refuses the next. */
    internal fun close() = call.cancel()

    private suspend fun duringCall(fetch: suspend () -> FetchResult): FetchResult = coroutineScope {
        if (!call.isActive) return@coroutineScope over
        val work = async { fetch() }
        val end = launch {
            call.join()
            work.cancel()
        }
        try {
            work.await()
        } catch (_: CancellationException) {
            // Of the call: the scope itself throws if it is the caller that was cancelled.
            over
        } finally {
            end.cancel()
        }
    }

    private suspend fun copy(path: String, into: OutputStream, maxBytes: Long): FetchResult {
        val file = RangedFile(maxBytes)
        try {
            val encoded = encodePath(path)
            while (!file.complete) {
                val range = Header("Range", "bytes=${file.received}-${file.received + RANGE_BYTES - 1}")
                val response = get(encoded, listOf(range))
                if (response.status == 403) return FetchResult.Refused
                val part = file.accept(response)
                currentCoroutineContext().ensureActive()
                into.write(part)
            }
        } catch (error: FetchException) {
            return FetchResult.Failed(error.kind, error.reason)
        } catch (error: LinkRequestException) {
            return FetchResult.Failed(if (error.answered) FetchFailure.BadAnswer else FetchFailure.NoAnswer, error.message)
        }
        return FetchResult.Ok(file.received)
    }

    internal companion object {
        /** Under the 1 MiB that a buffered response may have. */
        const val RANGE_BYTES = 512 * 1024
        private const val MAX_PATH_BYTES = 4096
        private val over = FetchResult.Failed(FetchFailure.CommandOver, "the command is over")
        private const val UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
        private const val HEX = "0123456789ABCDEF"
        private val PART = Regex("musegadget-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.part")
        private val partsUnderWay: MutableSet<String> = ConcurrentHashMap.newKeySet()

        fun encodePath(path: String): String {
            val clean = path.trimStart('/')
            if (clean.isEmpty()) throw FetchException("the path is empty", FetchFailure.BadPath)
            if (".." in clean.split('/')) throw FetchException("the path has a .. part", FetchFailure.BadPath)
            val bytes = clean.toByteArray()
            // One of megabytes, encoded, would not fit a message, and failing to send it would end the session.
            if (bytes.size > MAX_PATH_BYTES) throw FetchException("the path is too long", FetchFailure.BadPath)
            // Half of a surrogate pair became "?", which would name another file.
            if (String(bytes) != clean) throw FetchException("the path is not valid text", FetchFailure.BadPath)
            return bytes.joinToString("", prefix = "/fs/raw/") {
                val byte = it.toInt() and 0xff
                if (byte.toChar() in UNRESERVED) "${byte.toChar()}" else "%${HEX[byte shr 4]}${HEX[byte and 15]}"
            }
        }
    }
}

private class FetchException(val reason: String, val kind: FetchFailure = FetchFailure.BadAnswer) : Exception(reason)

/**
 * [bytes] as a person would say it, never more than it is: "8 MB", "1.5 MB", "300 bytes". A limit that is whole in either
 * way to count, by 1000 or by 1024, is given as the round number it was meant as.
 */
internal fun inWords(bytes: Long): String {
    val units = listOf("GB", "MB", "KB")
    for (base in listOf(1024L, 1000L)) units.forEachIndexed { index, unit ->
        val size = base.pow(units.size - index)
        if (bytes % size == 0L && bytes / size in 1..1023) return "${bytes / size} $unit"
    }
    units.forEachIndexed { index, unit ->
        val tenth = 1000L.pow(units.size - index) / 10
        if (bytes >= 10 * tenth) return "${bytes / tenth / 10}" + (bytes / tenth % 10).let { if (it > 0) ".$it" else "" } + " $unit"
    }
    return if (bytes == 1L) "1 byte" else "$bytes bytes"
}

private fun Long.pow(times: Int): Long = (1..times).fold(1L) { power, _ -> power * this }

/** Muse's storage for [CommandCall.forTest]. It answers as the VM does, so that a fetch checks all that it always does. */
internal fun testStorage(files: Map<String, ByteArray>, refused: Set<String>): VmGet {
    fun encode(path: String) = try {
        CallFiles.encodePath(path)
    } catch (error: FetchException) {
        throw IllegalArgumentException(error.reason)
    }
    val known = files.mapKeys { encode(it.key) }
    val kept = refused.map(::encode)
    return { path, headers ->
        val file = known[path]
        val first = headers.single { it.key == "Range" }.value.substringAfter("=").substringBefore("-").toInt()
        when {
            path in kept -> LinkSession.Response(403, emptyList(), ByteArray(0))
            file == null -> LinkSession.Response(404, emptyList(), ByteArray(0))
            file.isEmpty() -> LinkSession.Response(200, emptyList(), file)
            else -> {
                val part = file.copyOfRange(first, minOf(first + CallFiles.RANGE_BYTES, file.size))
                val range = Header("Content-Range", "bytes $first-${first + part.size - 1}/${file.size}")
                LinkSession.Response(206, listOf(range), part)
            }
        }
    }
}

/** Checks each answer against the range asked for and against the answers before it. */
private class RangedFile(private val maxBytes: Long) {
    var received = 0L
        private set
    var complete = false
        private set
    private var total: Long? = null
    private var version: List<String?>? = null

    /** The bytes of the file that follow the ones [received] before. */
    fun accept(response: LinkSession.Response): ByteArray {
        when (response.status) {
            200 -> acceptWhole(response)
            206 -> acceptRange(response)
            416 -> return acceptEnd(response)
            404 -> throw FetchException("there is no such file", FetchFailure.NotFound)
            else -> throw FetchException("HTTP ${response.status}")
        }
        received += response.body.size
        return response.body
    }

    private fun acceptWhole(response: LinkSession.Response) {
        if (received > 0) throw FetchException("the VM sent the whole file instead of a range")
        val length = response.header("Content-Length")
        if (length != null && length != "${response.body.size}") throw FetchException(WRONG_LENGTH)
        checkSize(response.body.size.toLong())
        complete = true
    }

    private fun acceptRange(response: LinkSession.Response) {
        val match = RANGE.matchEntire(response.header("Content-Range") ?: throw FetchException(NO_RANGE))
            ?: throw FetchException(NO_RANGE)
        val (first, last, all) = match.destructured
        val size = response.body.size
        if (first.toLong() != received) throw FetchException("the VM sent another range")
        if (size == 0 || size > CallFiles.RANGE_BYTES || last.toLong() != received + size - 1) {
            throw FetchException(WRONG_LENGTH)
        }
        checkTotal(all.toLongOrNull())
        val now = listOf(response.header("ETag"), response.header("Last-Modified"))
        if (now != (version ?: now)) throw FetchException(CHANGED, FetchFailure.Changed)
        version = now
        val end = received + size
        val total = total
        if (total != null && end > total) throw FetchException(WRONG_LENGTH)
        checkSize(maxOf(end, total ?: 0))
        // Without a total only a 416 tells where the file ends: the VM may cut any range short.
        complete = end == total
    }

    /** 416: no byte of the file is in the range, so it ends where the range starts. */
    private fun acceptEnd(response: LinkSession.Response): ByteArray {
        response.header("Content-Range")?.let {
            val match = NO_BYTES.matchEntire(it) ?: throw FetchException(NO_RANGE)
            checkTotal(match.groupValues[1].toLong())
        }
        // Without any byte before it, a bare 416 is no sign of an empty file.
        if (received == 0L && total == null) throw FetchException(NO_RANGE)
        if ((total ?: received) != received) throw FetchException(CHANGED, FetchFailure.Changed)
        complete = true
        return ByteArray(0)
    }

    private fun checkTotal(now: Long?) {
        if (now != null && now != (total ?: now)) throw FetchException(CHANGED, FetchFailure.Changed)
        total = total ?: now
    }

    private fun checkSize(size: Long) {
        if (size > maxBytes) throw FetchException("the file is over ${inWords(maxBytes)}", FetchFailure.TooLarge)
    }

    private fun LinkSession.Response.header(name: String): String? {
        val values = headers.filter { it.key.equals(name, ignoreCase = true) }.map { it.value }
        if (values.size > 1) throw FetchException("the VM sent $name twice")
        return values.firstOrNull()
    }

    private companion object {
        const val WRONG_LENGTH = "the VM's answer has a wrong length"
        const val NO_RANGE = "the VM's answer does not say its range"
        const val CHANGED = "the file changed during the fetch"

        // As \d, Android would take the digits of every script.
        val RANGE = Regex("bytes ([0-9]{1,18})-([0-9]{1,18})/([0-9]{1,18}|\\*)")
        val NO_BYTES = Regex("bytes \\*/([0-9]{1,18})")
    }
}
