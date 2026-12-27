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

import com.musegadgets.gadget.CommandCall
import com.musegadgets.gadget.CommandException
import com.musegadgets.gadget.CommandResult
import com.musegadgets.gadget.FetchResult
import com.musegadgets.gadget.MuseGadget
import com.musegadgets.gadget.Param
import java.io.ByteArrayOutputStream
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first

/** What Muse can do with the lamp. It is apart from the gadget, so that CommandsTest can run it without one. */
class LampCommands(private val lamp: Lamp, private val events: Events, private val pairingId: Flow<String?>) {
    fun declareOn(gadget: MuseGadget) {
        gadget.command(
            name = "lamp.set",
            description = "Switches the lamp on or off, and sets its colour and brightness. What is left out stays as it " +
                "is. Also removes a picture that the lamp shows. Returns the state the lamp is in afterwards.",
            required = mapOf("on" to Param.boolean("true for on, false for off.")),
            optional = mapOf(
                "color" to Param.string("One of: ${LampColor.names}."),
                "brightness" to Param.integer("From 1 to 100."),
            ),
            timeout = 5.seconds,
            handler = ::set,
        )
        gadget.command(
            name = "lamp.show_picture",
            description = "Shows a JPEG, PNG or WebP picture from your storage on the lamp's screen, until the next " +
                "lamp.set. The file may have up to 8 MB. Returns the picture's width and height.",
            required = mapOf("path" to Param.string("The path of the file in your storage.")),
            timeout = 60.seconds,
            handler = ::showPicture,
        )
    }

    /** The SDK has checked that the parameters are there and of their types. What is in them is still a stranger's. */
    fun set(call: CommandCall): CommandResult {
        val color = call.stringOrNull("color")?.let { name ->
            LampColor.find(name) ?: throw CommandException("color must be one of: ${LampColor.names}")
        }
        val brightness = call.intOrNull("brightness")
        if (brightness != null && brightness !in 1..100) throw CommandException("brightness must be from 1 to 100")
        val now = lamp.set(call.boolean("on"), color, brightness)
        events.add("command lamp.set: done")
        val result = mapOf("on" to now.on, "color" to now.color.wireName, "brightness" to now.brightness)
        // Or Muse would take a misspelt one for done.
        return CommandResult.ok(if (call.unknown.isEmpty()) result else result + ("ignored_parameters" to call.unknown.toList()))
    }

    suspend fun showPicture(call: CommandCall): CommandResult {
        val owner = pairingId.first()
        val picture = try {
            fetchPicture(call)
        } catch (error: CommandException) {
            events.add("command lamp.show_picture: refused")
            throw error
        }
        lamp.show(picture.bitmap)
        // The owner may have changed meanwhile, and LampApp's collector have removed the picture before this.
        if (pairingId.first() != owner) lamp.forgetPicture()
        events.add("command lamp.show_picture: done")
        return CommandResult.ok(mapOf("width" to picture.width, "height" to picture.height))
    }

    private suspend fun fetchPicture(call: CommandCall): Picture {
        val file = ByteArrayOutputStream()
        when (val fetched = call.files.fetch(call.string("path"), file, MAX_PICTURE_BYTES)) {
            is FetchResult.Ok -> Unit
            FetchResult.Refused -> throw CommandException("the lamp may not read this file")
            is FetchResult.Failed -> throw CommandException("the file did not come: ${fetched.reason}")
        }
        return Pictures.decode(file.toByteArray()) ?: throw CommandException("this is not a picture that the lamp can show")
    }

    private companion object {
        const val MAX_PICTURE_BYTES = 8_000_000L
    }
}
