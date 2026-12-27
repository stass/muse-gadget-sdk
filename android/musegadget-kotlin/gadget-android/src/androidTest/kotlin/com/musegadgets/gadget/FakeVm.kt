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
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import okhttp3.OkHttpClient

/** A Muse API and its one VM, on the device's loopback, which stays up when the network goes. */
internal class FakeMuse : Closeable {
    private val listening = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    private val api = LoopbackServer { request ->
        val vm = """{"vm_id":"vm-1","vm_url":"x","vm_auth_token":"bearer-secret"}"""
        LoopbackServer.response(200, if (request.target == "/fetch_vms") """{"vm_list":[$vm]}""" else "{}")
    }
    private val results = LinkedBlockingQueue<Map<String, Any?>>()
    val links = CopyOnWriteArrayList<Link>()

    /** Those of a gadget that talks to this in place of Muse. */
    fun parts(
        store: () -> StateStore, radio: SetupRadio = FakeRadio(), log: (String) -> Unit = {},
    ) = MuseGadget.Parts(
        openStore = { store() }, radio = { radio }, apiUrls = setOf(api.url), http = { OkHttpClient() },
        connector = { http, userAgent ->
            val real = OkHttpConnector(http, userAgent)
            LinkConnector { url, bearer, own ->
                real.connect(url.replace(Regex("^wss://[^/]*/"), "ws://127.0.0.1:${listening.localPort}/"), bearer, own)
            }
        },
        log = log,
    )

    init {
        thread(isDaemon = true) {
            while (true) {
                val socket = try { listening.accept() } catch (_: IOException) { return@thread }
                val link = Link(socket).also { links += it }
                thread(isDaemon = true) {
                    try {
                        socket.use { link.serve() }
                    } catch (_: IOException) {
                    } finally {
                        link.closedAt = System.nanoTime()
                    }
                }
            }
        }
    }

    /** Has the gadget run a command, and gives the result. */
    fun invoke(command: String, params: Map<String, Any?>): Map<String, Any?> {
        links.last().tell(mapOf("method" to "link.invoke", "id" to "i-1", "command" to command, "params" to params))
        return checkNotNull(results.poll(10, TimeUnit.SECONDS)) { "no result" } - setOf("method", "id")
    }

    override fun close() {
        listening.close()
        links.forEach { it.socket.close() }
        api.close()
    }

    inner class Link(val socket: Socket) {
        private val input = DataInputStream(socket.getInputStream().buffered())
        private lateinit var ciphers: NoiseCiphers
        private lateinit var vm: VmLink
        private var control = 0L

        @Volatile
        var closedAt: Long? = null

        fun serve() {
            upgrade()
            val handshake = NoiseXxResponder()
            handshake.readMessage1(read())
            write(handshake.writeMessage2())
            handshake.readMessage3(read())
            ciphers = handshake.split()
            vm = VmLink(ciphers)
            val messages = ControlStreamDecoder()
            while (true) {
                val request = vm.receive(read()) ?: continue
                if (request.path == "/api/gadget/control") {
                    control = request.streamId
                    send(VmLink.response(control, 200))
                } else if (request.path == "/api/gadget/me") {
                    val name = """{"result":{"muse_name":"Mia's Muse"}}"""
                    send(VmLink.response(request.streamId, 200, body = name.toByteArray(), end = true))
                } else if (request.streamId == control) {
                    messages.add(request.body)
                    while (true) handle(messages.next() ?: break)
                }
            }
        }

        private fun handle(message: Map<String, Any?>) {
            if (message["method"] != "link.register") results += message
            else tell(mapOf("type" to "res", "id" to message["id"], "ok" to true))
        }

        fun tell(message: Map<String, Any?>) = send(VmLink.bodyChunk(control, ControlStream.encode(message)))

        private fun send(envelope: ByteArray) = synchronized(this) { vm.seal(envelope).forEach(::write) }

        private fun upgrade() {
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) head.append(input.readByte().toInt().toChar())
            val key = head.lines().first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }.substringAfter(':').trim()
            val accept = MessageDigest.getInstance("SHA-1")
                .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray())
            socket.getOutputStream().write(
                ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                    "Sec-WebSocket-Accept: ${Base64.getEncoder().encodeToString(accept)}\r\n\r\n").toByteArray(),
            )
        }

        /** The next whole message. OkHttp sends each in one frame. */
        private fun read(): ByteArray {
            while (true) {
                val opcode = input.readUnsignedByte() and 0xf
                val short = input.readUnsignedByte() and 0x7f
                val length = when (short) {
                    126 -> input.readUnsignedShort()
                    127 -> input.readLong().toInt()
                    else -> short
                }
                val mask = ByteArray(4).also(input::readFully)
                val data = ByteArray(length).also(input::readFully)
                for (i in data.indices) data[i] = (data[i].toInt() xor mask[i % 4].toInt()).toByte()
                if (opcode == 2) return data
                if (opcode == 8) throw IOException("closed")
            }
        }

        private fun write(message: ByteArray) {
            val head = if (message.size < 126) byteArrayOf(0x82.toByte(), message.size.toByte())
            else byteArrayOf(0x82.toByte(), 126, (message.size shr 8).toByte(), message.size.toByte())
            check(message.size < 65536)
            socket.getOutputStream().write(head + message)
        }
    }
}

/** A phone at a [FakeRadio] whose window advertises. */
internal class FakePhone(private val radio: FakeRadio) {
    private val phone = SetupVectors.phone()
    private val answers = LinkedBlockingQueue<String>()

    /**
     * Pairs, and gives every status the gadget sent. A gadget made a moment ago may not have heard from Android yet that it
     * is online, most of all after a test that changed the network. So the phone tries that again, as a person would.
     */
    fun pair(): List<String> {
        val server = radio.server
        val assembler = ChunkAssembler()
        server.onNotify = { central, packet ->
            assembler.feed(packet)?.let { answers += String(it) }
            server.events.onNotificationSent(central, true)
            true
        }
        server.events.onConnected(PHONE)
        server.events.onMtu(PHONE, MTU)
        say(phone.hello())
        phone.ready(Json.parseObject(next()))
        say(phone.seal("""{"action":"pairing_client_finished"}"""))
        val confirmed = status()
        repeat(ONLINE_TRIES) {
            val statuses = provisioned()
            if (statuses.last() != "wifi_failed") return listOf(confirmed) + statuses
            Thread.sleep(ONLINE_WAIT_MS)
        }
        error("the gadget is not online")
    }

    private fun provisioned(): List<String> {
        say(phone.seal(provision()))
        val statuses = mutableListOf(status())
        while (statuses.last() != "auth_ok" && !statuses.last().contains("fail")) statuses += status()
        return statuses
    }

    private fun next() = checkNotNull(answers.poll(10, TimeUnit.SECONDS)) { "no answer from the gadget" }

    private fun status(): String {
        val answer = Json.parseObject(phone.open(Json.parseObject(next())))
        return (answer["status"] ?: answer["type"]).toString()
    }

    private fun say(message: Map<String, Any?>) = say(Json.write(message))

    private fun say(text: String) = BleFraming.encode(text.toByteArray(), MTU).forEach { radio.server.write(PHONE, it) }

    private companion object {
        const val PHONE = "synthetic-phone"
        const val MTU = 185
        const val ONLINE_TRIES = 100
        const val ONLINE_WAIT_MS = 100L
    }
}

internal class MemoryStore(@Volatile var saved: ByteArray? = null) : StateStore {
    override fun read() = saved

    override fun write(record: ByteArray) {
        saved = record
    }

    override fun erase() {
        saved = null
    }
}
