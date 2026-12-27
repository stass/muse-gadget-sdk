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

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RadioCallsTest {
    private fun callsTest(body: suspend TestScope.(RadioCalls) -> Unit) = runTest {
        body(RadioCalls(StandardTestDispatcher(testScheduler)))
    }

    @Test
    fun `calls run in order and give their result or exception`() = callsTest { calls ->
        val order = mutableListOf<Int>()
        calls.post { order += 1 }
        assertEquals("a", calls.call { order += 2; "a" })
        calls.post { throw SecurityException() }
        calls.finish { order += 3 }
        assertEquals(listOf(1, 2, 3), order)
        assertTrue(runCatching { calls.call { throw SecurityException() } }.exceptionOrNull() is SecurityException)
        assertTrue(calls.call<String?> { null } == null)
    }

    @Test
    fun `a call that nobody waits for any more does not start`() = runTest {
        val bluetooth = TestCoroutineScheduler()
        val calls = RadioCalls(StandardTestDispatcher(bluetooth))
        var ran = false
        val caller = launch(start = CoroutineStart.UNDISPATCHED) { calls.call { ran = true } }
        caller.cancelAndJoin()
        bluetooth.runCurrent()
        assertEquals(false, ran)
    }

    @Test
    fun `while a call hangs its caller and others go on, and its result is given back`() {
        val executor = Executors.newSingleThreadExecutor()
        val thread: CoroutineDispatcher = executor.asCoroutineDispatcher()
        val began = CountDownLatch(1)
        val hang = CountDownLatch(1)
        val abandoned = mutableListOf<String>()
        val undone = mutableListOf<String>()
        try {
            runTest {
                val calls = RadioCalls(thread)
                val first = async {
                    runCatching {
                        calls.call(abandoned = { abandoned += it }) {
                            began.countDown()
                            hang.await()
                            "late"
                        }
                    }
                }
                runCurrent()
                began.await()
                assertTrue(first.await().exceptionOrNull() is BluetoothHangsException)
                assertEquals(RadioCalls.CALL_TIMEOUT_MS, currentTime)
                assertTrue(runCatching { calls.call { "never" } }.exceptionOrNull() is BluetoothHangsException)
                calls.finish { undone += "first" }
                assertEquals(RadioCalls.CALL_TIMEOUT_MS, currentTime)
                hang.countDown()
                executor.submit {}.get() // After all that was asked for.
                assertEquals(listOf("late"), abandoned)
                assertEquals(listOf("first"), undone)
            }
        } finally {
            hang.countDown()
            executor.shutdown()
        }
    }
}
