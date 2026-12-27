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

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import com.musegadgets.gadget.GadgetServiceState
import com.musegadgets.gadget.GadgetState
import com.musegadgets.gadget.MuseGadgetService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** The lamp, what the gadget is doing, and what a person can do about it. */
class MainActivity : Screen() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        show(R.layout.activity_main)
    }

    override fun CoroutineScope.update() {
        launch { app.lamp.state.collect(::showLamp) }
        launch { app.gadget.state.collect(::showGadget) }
        launch { MuseGadgetService.state.collect(::showService) }
    }

    internal fun showLamp(lamp: LampState) {
        findViewById<LampView>(R.id.lamp).lamp = lamp
        setText(R.id.lamp_text, lamp.text(this))
    }

    internal fun showService(service: GadgetServiceState) = setText(R.id.service, service.text(this))

    internal fun showGadget(state: GadgetState) {
        setText(R.id.title, state.title(this))
        setText(R.id.text, state.text(this))
        val pair = Choice(R.string.pair) { open(PairActivity::class.java) }
        val unpair = Choice(R.string.unpair) { startActivity(ForgetActivity.unpair(this)) }
        val token = Choice(R.string.token) { open(TokenActivity::class.java) }
        val reset = Choice(R.string.reset) { startActivity(ForgetActivity.reset(this)) }
        val events = Choice(R.string.events) { open(EventsActivity::class.java) }
        val choices = when (state) {
            is GadgetState.NotPaired -> listOf(pair, token, events, reset)
            is GadgetState.Offline, is GadgetState.Connected -> listOf(unpair, token, events, reset)
            GadgetState.Unreadable -> listOf(reset, events)
            // It may pass by itself, and a reset would erase a good pairing.
            GadgetState.StorageUnavailable, GadgetState.Loading, GadgetState.Stopped -> listOf(events)
        }
        showChoices(choices, listOf(R.id.first, R.id.second, R.id.third, R.id.fourth))
    }

    private fun open(screen: Class<out Activity>) = startActivity(Intent(this, screen))
}
