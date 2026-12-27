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

import java.io.IOException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay

/** A VM in memory, on the other end of a [LinkSocket]. */
internal class MemoryVm(private val accepts: Boolean = true, private val answers: Boolean = true) : LinkSocket {
    var closeMillis = 0L
    private val toGadget = Channel<ByteArray>(Channel.UNLIMITED)
    private val responder = NoiseXxResponder()
    private val control = ControlStreamDecoder()
    private var received = 0
    private lateinit var link: VmLink
    private var controlStream = 0L
    val messages = mutableListOf<Map<String, Any?>>()

    /** How the gadget ended the connection first, if it did. */
    var ended: String? = null
        private set

    override suspend fun receive(): ByteArray = toGadget.receive()

    override suspend fun send(message: ByteArray) {
        if (!answers) return
        when (received++) {
            0 -> {
                responder.readMessage1(message)
                toGadget.trySend(responder.writeMessage2())
            }
            1 -> {
                responder.readMessage3(message)
                link = VmLink(responder.split())
            }
            else -> link.receive(message)?.let(::handle)
        }
    }

    private fun handle(request: VmLink.Received) {
        if (request.path == "/api/gadget/control") {
            controlStream = request.streamId
            answer(VmLink.response(controlStream, 200))
        } else if (request.path == "/api/gadget/me") {
            val name = """{"result":{"muse_name":"Mia's Muse"}}""".toByteArray()
            answer(VmLink.response(request.streamId, 200, body = name, end = true))
        } else if (request.kind == "body_chunk") {
            control.add(request.body)
            while (true) {
                val message = control.next() ?: break
                if (message["method"] == "link.register") say(mapOf("id" to message["id"], "ok" to accepts))
                else messages += message
            }
        }
    }

    private fun answer(envelope: ByteArray) = link.seal(envelope).forEach { toGadget.trySend(it) }

    fun say(message: Map<String, Any?>) = answer(VmLink.bodyChunk(controlStream, ControlStream.encode(message)))

    fun removeGadget() = say(mapOf("event" to "link.unpaired"))

    fun drop() {
        toGadget.close(IOException("dropped"))
    }

    override suspend fun close() {
        delay(closeMillis)
        ended = ended ?: "closed"
        toGadget.cancel()
    }

    override fun abort() {
        ended = ended ?: "aborted"
        toGadget.close(IOException("aborted"))
    }
}
