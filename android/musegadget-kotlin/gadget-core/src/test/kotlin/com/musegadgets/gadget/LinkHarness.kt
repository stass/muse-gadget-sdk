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

import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

/** Runs tasks elsewhere, but keeps those that come while it is [held]. */
internal class HeldDispatcher : CoroutineDispatcher() {
    private val kept = LinkedBlockingQueue<Runnable>()
    @Volatile var held = true

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        if (held) kept += block else Dispatchers.Default.dispatch(context, block)
    }

    /** Waits until a task was kept, then lets all run. */
    fun release() {
        val first = checkNotNull(kept.poll(20, TimeUnit.SECONDS)) { "nothing was dispatched" }
        held = false
        for (task in listOf(first) + kept) Dispatchers.Default.dispatch(EmptyCoroutineContext, task)
    }
}
