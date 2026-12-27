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

package com.example.acmelamp

import android.app.Application
import com.musegadgets.gadget.GadgetConfig
import com.musegadgets.gadget.GadgetState
import com.musegadgets.gadget.MuseGadget
import com.musegadgets.gadget.MuseGadgetService
import com.musegadgets.gadget.PairingWindow
import com.musegadgets.gadget.PairingWindowState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch

/**
 * The gadget lives here, and not in an activity: Android also starts this process without any screen, for the service.
 * What a screen shows and must outlive it is here too.
 */
class LampApp : Application() {
    lateinit var gadget: MuseGadget
        private set
    val lamp = Lamp()
    val events = Events()

    /** For work that goes on when a screen is gone. It runs on the main thread. */
    val scope: CoroutineScope = MainScope()

    override fun onCreate() {
        super.onCreate()
        events.add("the app's process started")
        gadget = MuseGadget.create(
            this,
            GadgetConfig(
                modelId = "acme-lamp",
                modelName = "Acme Lamp",
                displayName = getString(R.string.app_name),
                version = BuildVersion.of(this),
                dataNotice = getString(R.string.data_notice),
                guide = GUIDE,
            ),
        )
        LampCommands(lamp, events, gadget.pairingId).declareOn(gadget)
        gadget.start()

        // The picture is the owner's, and must not be there for the next one. It is in memory only. An app that saves
        // something of an owner's saves this id beside it, and erases it when the two differ: see the README.
        scope.launch { gadget.pairingId.collect { lamp.forgetPicture() } }
        scope.launch { gadget.state.collect(::onGadgetState) }
        scope.launch { MuseGadgetService.state.collect { events.add("service: $it") } }
        scope.launch { gadget.pairing.window.filterNotNull().collectLatest(::noteEvents) }
    }

    private fun onGadgetState(state: GadgetState) {
        // Its text never has the name of the owner's Muse in it.
        events.add("gadget: $state")
        // Nothing to stay alive for.
        if (state is GadgetState.NotPaired) MuseGadgetService.stop()
    }

    private suspend fun noteEvents(window: PairingWindow): Unit = coroutineScope {
        launch { window.lastFailure.filterNotNull().collect { events.add("a phone did not get through: $it") } }
        launch { window.state.collect { events.add("pairing: ${describe(it)}") } }
    }

    // The SDK keeps the last window, and this which one a person has seen the end of.

    private val dismissed = MutableStateFlow<PairingWindow?>(null)

    /** The last pairing window. Null if there was none, or if it was dismissed. */
    val pairing: Flow<PairingWindow?>
        get() = combine(gadget.pairing.window, dismissed) { window, seen -> window.takeIf { it !== seen } }

    /** Forgets how the last window ended, so that a screen can begin anew. */
    fun dismissPairing() {
        val window = gadget.pairing.window.value ?: return
        if (window.state.value.isFinal) dismissed.value = window
    }

    fun closePairing() {
        gadget.pairing.window.value?.close()
    }

    // Unpairing and the reset go on when the screen that asked for them is turned or left.

    private val shownForgetting = MutableStateFlow(Forgetting.Idle)
    val forgetting: StateFlow<Forgetting> = shownForgetting.asStateFlow()

    fun forget(everything: Boolean) {
        if (shownForgetting.value == Forgetting.Working) return
        shownForgetting.value = Forgetting.Working
        scope.launch {
            val done = if (everything) gadget.reset() else gadget.unpair()
            events.add("${if (everything) "reset" else "unpair"}: ${if (done) "done" else "failed"}")
            shownForgetting.value = if (done) Forgetting.Done else Forgetting.Failed
        }
    }

    fun dismissForgetting() {
        if (shownForgetting.value != Forgetting.Working) shownForgetting.value = Forgetting.Idle
    }
}

enum class Forgetting { Idle, Working, Done, Failed }

val PairingWindowState.isFinal: Boolean get() = this is PairingWindowState.Closed || this == PairingWindowState.Paired

/** For the list of events and for adb: without the gadget's Bluetooth name, which phones know it by. */
fun describe(state: PairingWindowState): String =
    if (state is PairingWindowState.Advertising) "Advertising(hasSdkToken=${state.hasSdkToken})" else state.toString()
