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

import java.io.Closeable
import java.io.IOException

/**
 * Opens the app's store when it is first used, which is not on the main thread, and tries again at each use until it can.
 * Until then every use throws what [open] threw, and [StateKeeper] takes that for storage that fails just now. So a store
 * that another process has, or that is locked away until the device's first unlock, never looks like a new install, and
 * is taken up as soon as it is free.
 *
 * Once closed it opens nothing: a use that was on its way would otherwise take the store, and nobody would give it back.
 */
internal class LateStore(private val log: (String) -> Unit, private val open: () -> StateStore) : StateStore, Closeable {
    private var opened: StateStore? = null
    private var closed = false

    @Synchronized
    private fun store(): StateStore {
        if (closed) throw IOException("the store is closed")
        return opened ?: try {
            open().also { opened = it }
        } catch (error: StoreInUseException) {
            log("another process of this app has the gadget; only one can")
            throw error
        }
    }

    override fun read(): ByteArray? = store().read()

    override fun write(record: ByteArray) = store().write(record)

    override fun erase() = store().erase()

    @Synchronized
    override fun close() {
        closed = true
        (opened as? Closeable)?.close()
    }
}
