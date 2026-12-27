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

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.musegadgets.gadget.MuseGadgetService
import com.musegadgets.gadget.PairingWindowState
import java.io.File
import kotlinx.coroutines.launch

/**
 * Drives the sample over adb, in the debug build only. The answer is the broadcast's result, which adb prints and Android
 * does not log:
 *
 * ```
 * adb shell am broadcast -n com.example.acmelamp/.DebugReceiver -a status
 * ```
 *
 * The other actions are `set-token`, `open-pairing`, `close-pairing` and `unpair`. `set-token` takes the token from the
 * file `files/sdk-token` of the app, and deletes the file. So the token is on no command line, and in no log.
 */
class DebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as LampApp
        val answer = goAsync()
        app.scope.launch {
            answer.resultData = try {
                app.run(intent.action)
            } catch (error: Exception) {
                "failed: ${error.javaClass.simpleName}"
            }
            answer.finish()
        }
    }

    private suspend fun LampApp.run(action: String?): String = when (action) {
        "status" -> status()
        "set-token" -> setToken(File(filesDir, "sdk-token"))
        "open-pairing" -> {
            val problems = gadget.pairing.check()
            if (problems.isEmpty()) gadget.pairing.open()
            if (problems.isEmpty()) "opening" else "not opened: $problems"
        }
        "close-pairing" -> {
            closePairing()
            "closing"
        }
        "unpair" -> if (gadget.unpair()) "unpaired" else "failed: the pairing is still saved"
        else -> "unknown action"
    }

    private suspend fun LampApp.setToken(file: File): String {
        if (!file.exists()) return "failed: there is no files/sdk-token"
        val token = try {
            file.readText()
        } finally {
            check(file.delete()) { "the file with the token is still there" }
        }
        return try {
            if (gadget.sdkToken.set(token).await()) "saved: ${gadget.sdkToken.fingerprint}" else "failed: not saved"
        } catch (_: IllegalArgumentException) {
            "failed: this is not an SDK token"
        }
    }

    private fun LampApp.status(): String {
        val pairing = gadget.pairing.window.value
        val window = pairing?.state?.value
        return listOf(
            "gadget: ${gadget.state.value}",
            "pairing window: ${window?.let(::describe) ?: "none"}",
            "why the last phone did not get through: ${pairing?.lastFailure?.value ?: "nothing is known"}",
            "Bluetooth name: ${(window as? PairingWindowState.Advertising)?.bleName ?: "only while a phone can find it"}",
            "what keeps it from pairing: ${gadget.pairing.check().ifEmpty { "nothing" }}",
            "service: ${MuseGadgetService.state.value}",
            "SDK token: ${gadget.sdkToken.state.value}",
            "lamp: ${lamp.state.value}",
        ).joinToString("\n", prefix = "\n")
    }
}
