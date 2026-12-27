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

// What the example takes from its app and from androidx, so that the tests need no more libraries.
package com.musegadgets.gadget.example

import android.app.Activity
import android.view.View
import com.musegadgets.gadget.GadgetState
import com.musegadgets.gadget.PairingFailure
import com.musegadgets.gadget.PairingProblem
import com.musegadgets.gadget.PairingWindowState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope

internal class Light(val on: Boolean, val brightness: Int)

internal object lamp {
    private var brightness = 100

    suspend fun set(on: Boolean, level: Int?): Light {
        brightness = level ?: brightness
        kotlinx.coroutines.yield()
        return Light(on, brightness)
    }
}

abstract class ComponentActivity : Activity() {
    val lifecycleScope: CoroutineScope = MainScope()

    class TokenField {
        fun onDone(action: (String) -> Unit) = action("")
    }

    val tokenField = TokenField()
    val pairButton: View get() = View(this)

    fun showState(state: GadgetState) = title(state)

    fun showPairing(state: PairingWindowState, failure: PairingFailure?) = title(state to failure)

    fun showProblems(problems: List<PairingProblem>) = title(problems)

    fun showNotice(text: String, then: () -> Unit) {
        title(text)
        then()
    }

    private fun title(value: Any) {
        title = value.toString()
    }
}
