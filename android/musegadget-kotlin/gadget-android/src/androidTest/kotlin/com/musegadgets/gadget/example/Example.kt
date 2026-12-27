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

// The example of the design document, section 6, as it stands there. It is compiled, not run.
package com.musegadgets.gadget.example

import android.app.Application
import android.os.Bundle
import com.musegadgets.gadget.CommandResult
import com.musegadgets.gadget.GadgetConfig
import com.musegadgets.gadget.MuseGadget
import com.musegadgets.gadget.MuseGadgetService
import com.musegadgets.gadget.Param
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch

class LampApp : Application() {
    lateinit var gadget: MuseGadget

    override fun onCreate() {
        super.onCreate()
        gadget = MuseGadget.create(this, GadgetConfig(
            modelId = "acme-lamp",                  // [a-z0-9-]{1,64}, not muse-…
            modelName = "Acme Lamp",
            displayName = "Desk lamp",
            version = "1.0.0",
            guide = "# Acme Lamp\n\nA desk lamp with one white light. …",
            dataNotice = "This lamp takes on, off and brightness commands from " +
                "your Muse. It has no microphone or camera, and sends back only " +
                "each command's result.",
        ))

        gadget.command(
            name = "lamp.set",
            description = "Switch the lamp on or off and set its brightness. " +
                "Returns the state it is in afterwards.",
            required = mapOf("on" to Param.boolean("true for on.")),
            optional = mapOf("brightness" to Param.integer("1 to 100. Default: unchanged.")),
            timeout = 5.seconds,
        ) { call ->
            val level = call.intOrNull("brightness")
            if (level != null && level !in 1..100)
                return@command CommandResult.error("brightness must be 1 to 100")
            val now = lamp.set(call.boolean("on"), level)            // a suspend function
            CommandResult.ok(mapOf("on" to now.on, "brightness" to now.brightness))
        }

        gadget.start()      // from now on: connected whenever paired and online
    }
}

class SetupActivity : ComponentActivity() {
    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        val gadget = (application as LampApp).gadget
        lifecycleScope.launch { gadget.state.collect(::showState) }

        tokenField.onDone { gadget.sdkToken.set(it) }       // the maker's own token, once
        pairButton.setOnClickListener {
            val problems = gadget.pairing.check()           // Bluetooth off, permission missing, …
            if (problems.isNotEmpty()) return@setOnClickListener showProblems(problems)
            showNotice(gadget.config.dataNotice) {          // tell the person first
                gadget.pairing.open()
            }
        }
        lifecycleScope.launch {
            gadget.pairing.window.filterNotNull().collectLatest { window ->     // also one that an earlier activity opened
                window.state.combine(window.lastFailure, ::Pair)
                    .collect { (state, failure) -> showPairing(state, failure) }
            }
        }
        MuseGadgetService.start(this)   // keeps the process alive with the screen off
    }
}
