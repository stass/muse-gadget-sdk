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

import android.graphics.Bitmap
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.musegadgets.gadget.CommandCall
import com.musegadgets.gadget.CommandException
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/** Runs the lamp's commands without a gadget and without Muse. */
@RunWith(AndroidJUnit4::class)
class CommandsTest {
    private val lamp = Lamp()

    private fun commands(pairingId: Flow<String?> = MutableStateFlow("a")) = LampCommands(lamp, Events(), pairingId)

    private fun refusal(command: suspend () -> Unit) =
        assertThrows(CommandException::class.java) { runBlocking { command() } }.message

    @Test
    fun theLampIsSet() = runBlocking {
        val result = commands().set(CommandCall.forTest(mapOf("on" to true, "color" to "blue", "brightness" to 40)))
        assertEquals(mapOf("on" to true, "color" to "blue", "brightness" to 40), result.payload)
        assertEquals(LampState(on = true, LampColor.Blue, 40), lamp.state.value)
        val misspelt = commands().set(CommandCall.forTest(mapOf("on" to true), unknown = setOf("colour")))
        assertEquals(listOf("colour"), misspelt.payload!!["ignored_parameters"])
    }

    @Test
    fun whatTheLampCannotDoIsTold() {
        assertEquals("brightness must be from 1 to 100", refusal {
            commands().set(CommandCall.forTest(mapOf("on" to true, "brightness" to 0)))
        })
        assertEquals("color must be one of: ${LampColor.names}", refusal {
            commands().set(CommandCall.forTest(mapOf("on" to true, "color" to "pink")))
        })
        assertEquals(LampState(), lamp.state.value)
    }

    @Test
    fun aPictureIsShownToItsOwnerOnly() = runBlocking {
        val file = ByteArrayOutputStream()
        Bitmap.createBitmap(30, 20, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, file)
        val call = CommandCall.forTest(mapOf("path" to "a.png"), files = mapOf("a.png" to file.toByteArray()))
        assertEquals(mapOf("width" to 30, "height" to 20), commands().showPicture(call).payload)
        assertNotNull(lamp.state.value.picture)

        var owner = 0
        commands(flow { emit("${owner++}") }).showPicture(call)
        assertNull(lamp.state.value.picture)
    }

    @Test
    fun aPictureThatDoesNotComeIsTold() {
        fun told(path: String) = refusal {
            val files = mapOf("page.html" to "<html>".toByteArray(), "large" to ByteArray(8_000_001))
            commands().showPicture(CommandCall.forTest(mapOf("path" to path), files, refusedFiles = setOf("secret")))
        }
        assertEquals("this is not a picture that the lamp can show", told("page.html"))
        assertEquals("the file did not come: the file is over 8 MB", told("large"))
        assertEquals("the file did not come: there is no such file", told("other"))
        assertEquals("the lamp may not read this file", told("secret"))
        assertNull(lamp.state.value.picture)
    }
}
