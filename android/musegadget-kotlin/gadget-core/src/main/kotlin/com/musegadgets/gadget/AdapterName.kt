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

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The adapter's name, which is the gadget's while a window is open: Android puts no other in an advertisement. The
 * device's own is saved before that, and forgotten only when it is back for certain or a person has chosen another.
 *
 * Android changes a name some time after it was asked to, and in the order it was asked. All here is for [owner].
 */
internal class AdapterName(
    private val scope: CoroutineScope,
    private val owner: CoroutineDispatcher,
    private val radio: SetupRadio,
    private val calls: RadioCalls,
    private val keeper: StateKeeper,
    private val clockMillis: () -> Long,
    private val log: (String) -> Unit,
) {
    private class Change(val original: String, val ours: String)

    private class Sighting(val name: String, val since: Long)

    /** Kept besides the record's copy, which cannot always be saved. */
    private var change: Change? = null

    /**
     * How many more times the original is asked for before its sight is trusted: the gadget's name may be yet to come.
     */
    private var doubts = DOUBTS

    /** The name as [isBack] last found it, and since when it has been that. */
    private var seen: Sighting? = null
    private var inUse = false
    private var restoring: Job? = null

    /** Runs [window], which may [take] the name. It is put back afterwards, now or later, and also if it was before. */
    suspend fun <T> lend(window: suspend () -> T): T {
        inUse = true
        try {
            restoring?.cancelAndJoin()
            return window()
        } finally {
            withContext(NonCancellable) {
                val done = putBack()
                inUse = false
                if (!done) keepRestoring()
            }
        }
    }

    /** Puts the name back if a window of an earlier process did not. */
    fun restore() {
        if (!inUse && restoring?.isActive != true) keepRestoring()
    }

    /** Asks for the name [ours]; [becomes] tells when it is there. Returns why not, if it could not. */
    suspend fun take(ours: String): PairingClosedReason? {
        val now = calls.call { radio.name() } ?: return PairingClosedReason.BluetoothFailed
        val original = if (isGadgetName(now)) change?.original ?: keeper.record?.adapterName else now
        if (original != null && !isGadgetName(original) && !keeper.update { it.copy(adapterName = original, gadgetName = null) }) {
            return PairingClosedReason.StorageUnavailable
        }
        // The name of another gadget goes back as it is, and not in the record: only that gadget can know the original.
        change = (original ?: now).takeIf { it != ours }?.let { Change(it, ours) }
        seen = null
        val before = doubts
        doubts = DOUBTS
        if (calls.call { radio.setName(ours) }) return null
        doubts = before
        return PairingClosedReason.BluetoothFailed
    }

    /** Whether the name is [name] within a short time. */
    suspend fun becomes(name: String): Boolean = withTimeoutOrNull(NAME_TIMEOUT_MS) {
        while (calls.call { radio.name() } != name) delay(NAME_POLL_MS)
        true
    } ?: false

    /** False if that must be tried again, as when Bluetooth is off. */
    private suspend fun putBack(): Boolean = try {
        val change = change ?: keeper.record?.run { adapterName?.let { Change(it, nameInItsPlace) } }
        val done = change == null || isBack(change)
        if (done && change != null) {
            this.change = null
            // If this is not saved, the next start finds the original, or a person's name, and asks for nothing worse.
            keeper.update { if (it.adapterName == null) null else it.copy(adapterName = null, gadgetName = null) }
        }
        done
    } catch (error: Exception) {
        currentCoroutineContext().ensureActive()
        log("the Bluetooth name was not put back: ${error.javaClass.simpleName}")
        false
    }

    private suspend fun isBack(change: Change): Boolean {
        val now = calls.call { radio.name() } ?: return false
        if (now == change.ours) doubts = 0
        val sighting = seen?.takeIf { it.name == now } ?: Sighting(now, clockMillis()).also { seen = it }
        // Another gadget puts back what it found, which may be ours, when its window ends. Not if its process died.
        val abandoned = isGadgetName(now) && clockMillis() - sighting.since >= ABANDONED_MS
        return when {
            now == change.original && doubts == 0 -> true
            now == change.ours || now != change.original && abandoned ->
                calls.call { radio.setName(change.original) } && becomes(change.original)
            now == change.original -> {
                // Asked for after the gadget's name, so it also comes after it.
                if (calls.call { radio.setName(change.original) }) doubts--
                false
            }
            else -> !isGadgetName(now)
        }
    }

    private fun keepRestoring() {
        restoring = scope.launch(owner) {
            val turnedOn = Channel<Unit>(Channel.CONFLATED)
            var watch: AutoCloseable? = null
            try {
                watch = watch { on -> if (on) turnedOn.trySend(Unit) }
                var pause = FIRST_RETRY_MS
                while (!putBack()) {
                    withTimeoutOrNull(pause) { turnedOn.receive() }
                    pause = minOf(2 * pause, LAST_RETRY_MS)
                }
            } finally {
                withContext(NonCancellable) { watch?.let { calls.finish(it::close) } }
            }
        }
    }

    /** Null if that failed; then the retries have to do. */
    private suspend fun watch(onChange: (on: Boolean) -> Unit): AutoCloseable? = try {
        calls.call(abandoned = AutoCloseable::close) { radio.watch(onChange) }
    } catch (error: Exception) {
        currentCoroutineContext().ensureActive()
        log("Bluetooth is not watched: ${error.javaClass.simpleName}")
        null
    }

    private companion object {
        const val NAME_TIMEOUT_MS = 3_000L
        const val NAME_POLL_MS = 50L
        const val FIRST_RETRY_MS = 1_000L
        const val LAST_RETRY_MS = 300_000L

        /**
         * Three windows of the default length. Asked for too early, the original would take the name from under a window
         * that is open; too late, the device only has a wrong name for longer.
         */
        const val ABANDONED_MS = 30 * 60_000L

        /** With the growing pauses between them, about a minute. */
        const val DOUBTS = 6

        val GADGET_NAME = Regex("MuseGadget[0-9A-F]{6}")

        fun isGadgetName(name: String) = GADGET_NAME.matches(name)
    }
}
