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

import androidx.test.platform.app.InstrumentationRegistry
import java.io.Closeable
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class LateStoreTest {
    private class Opened(private val store: StateStore = MemoryStore()) : StateStore by store, Closeable {
        var closed = 0

        override fun close() {
            closed++
        }
    }

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun aUseAfterTheCloseOpensNothing() {
        var opens = 0
        val store = LateStore({}) { opens++; Opened() }
        store.close()
        assertThrows(IOException::class.java) { store.read() }
        assertThrows(IOException::class.java) { store.write(byteArrayOf(1)) }
        assertThrows(IOException::class.java) { store.erase() }
        assertEquals(0, opens)
    }

    @Test
    fun aStoreInUseIsClosedAndNotUsedAgain() {
        val opened = Opened()
        val store = LateStore({}) { opened }
        assertNull(store.read())
        store.close()
        assertEquals(1, opened.closed)
        assertThrows(IOException::class.java) { store.read() }
    }

    /** The load of a gadget that is closed at once, with the real store and its lock. */
    @Test
    fun aLateLoadDoesNotKeepTheLock() {
        val late = LateStore({}) { SealedStore.open(context) }
        late.close()
        runCatching { late.read() }
        SealedStore.open(context).close()
    }
}
