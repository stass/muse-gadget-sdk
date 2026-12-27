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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Makes the calls to Android's Bluetooth, which may block for seconds, on [thread], one after the other and in the
 * order they were asked for. [thread] must run one task at a time. Nobody waits longer than a deadline for a call that
 * hangs; until it returns, others fail at once.
 *
 * This has no end of its own: what a window has to undo is still done after its scope was cancelled.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class RadioCalls(thread: CoroutineDispatcher, private val log: (String) -> Unit = {}) {
    private val scope = CoroutineScope(SupervisorJob() + thread)

    /** How many calls have ended. Written only on the thread. */
    @Volatile private var ended = 0

    /** What [ended] was when somebody had waited too long: until it changes, the thread hangs. */
    @Volatile private var givenUpAt = -1

    private val hangs: Boolean get() = ended == givenUpAt

    /**
     * The result of [block], or its exception. If the caller stops waiting, [block] does not start any more; if it has
     * started, its result goes to [abandoned].
     */
    suspend fun <T> call(limitMillis: Long = CALL_TIMEOUT_MS, abandoned: (T) -> Unit = {}, block: () -> T): T {
        if (hangs) throw BluetoothHangsException()
        val result = CompletableDeferred<T>()
        post {
            if (result.isActive) {
                try {
                    val value = block()
                    if (!result.complete(value)) abandoned(value)
                } catch (error: Exception) {
                    if (!result.completeExceptionally(error)) throw error
                }
            }
        }
        var taken = false
        try {
            withTimeoutOrNull(limitMillis) { result.join() }
            val ended = ended // Read first, or a call that ends just now would not be counted.
            if (result.isCompleted) {
                taken = true
                return result.await()
            }
            givenUpAt = ended
            throw BluetoothHangsException()
        } finally {
            if (!taken && !result.cancelled() && result.getCompletionExceptionOrNull() == null) {
                post { abandoned(result.getCompleted()) }
            }
        }
    }

    /** False if there was a result already. */
    private fun CompletableDeferred<*>.cancelled() = completeExceptionally(BluetoothHangsException())

    /** Runs [block] whatever becomes of the caller. Returns when it is done, or takes too long. */
    suspend fun finish(block: () -> Unit) {
        val done = Job()
        post {
            try {
                block()
            } finally {
                done.complete()
            }
        }
        if (hangs) return
        withTimeoutOrNull(CALL_TIMEOUT_MS) { done.join() }
        val ended = ended
        if (!done.isCompleted) givenUpAt = ended
    }

    /** Runs [block] later. Returns at once, from any thread. */
    fun post(block: () -> Unit) {
        scope.launch {
            try {
                block()
            } catch (error: Exception) {
                log("Bluetooth failed: ${error.javaClass.simpleName}")
            } finally {
                ended++
            }
        }
    }

    companion object {
        /** Longer than the 5 s after which Android itself gives up most calls to its Bluetooth process. */
        const val CALL_TIMEOUT_MS = 6_000L

        /** `openGattServer` waits up to 10 s for its registration. */
        const val OPEN_TIMEOUT_MS = 12_000L
    }
}

internal class BluetoothHangsException : IOException("Bluetooth does not answer")
