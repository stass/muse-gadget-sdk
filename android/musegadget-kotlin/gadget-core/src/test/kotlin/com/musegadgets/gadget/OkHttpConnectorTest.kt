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
import java.net.InetAddress
import java.net.ProtocolException
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.encodeUtf8
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class OkHttpConnectorTest {
    private val limit = OkHttpConnector.MAX_MESSAGE_BYTES

    private suspend fun connect(port: Int, pingMillis: Long = 20_000): LinkSocket {
        lateinit var socket: LinkSocket
        OkHttpConnector(OkHttpClient(), "agent", pingMillis).connect("ws://127.0.0.1:$port/", "bearer") { socket = it }
        return socket
    }

    /** Upgrades one connection, and then does [action] with it. */
    private fun withServer(action: (Socket) -> Unit, test: suspend (port: Int) -> Unit) =
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            thread(isDaemon = true) {
                server.accept().use { socket ->
                    val head = socket.getInputStream().bufferedReader()
                    val key = generateSequence { head.readLine().ifEmpty { null } }
                        .first { it.startsWith("Sec-WebSocket-Key: ") }.substringAfter(": ")
                    val accept = (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encodeUtf8().sha1().base64()
                    socket.getOutputStream().write(
                        ("HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(),
                    )
                    action(socket)
                }
            }
            runBlocking { withTimeout(20_000) { test(server.localPort) } }
        }

    @Test
    fun `a server that answers no ping is given up`() {
        val over = CountDownLatch(1)
        withServer({ over.await() }) { port ->
            val socket = connect(port, pingMillis = 50)
            assertThrows(IOException::class.java) { runBlocking { withTimeout(10_000) { socket.receive() } } }
            over.countDown()
        }
        assertEquals(20_000, OkHttpConnector(OkHttpClient(), "agent").pingMillis)
    }

    @Test
    fun `a flood of pings ends the connection`() {
        val over = CountDownLatch(1)
        val flood = { socket: Socket ->
            repeat(InboundLimits.MAX_CONTROL_FRAMES + 1) { socket.getOutputStream().write(frame(0x89, 125)) }
            over.await()
        }
        withServer(flood) { port ->
            val socket = connect(port)
            assertThrows(IOException::class.java) { runBlocking { withTimeout(10_000) { socket.receive() } } }
            over.countDown()
        }
    }

    @Test
    fun `only so many control frames may come in a minute`() {
        var now = -5L
        val source = Buffer()
        val limits = InboundLimits(source, 1000) { now }
        fun ping(count: Int) = repeat(count) {
            source.write(frame(0x89, 1))
            limits.read(Buffer(), 100)
        }
        ping(InboundLimits.MAX_CONTROL_FRAMES)
        now += InboundLimits.WINDOW_NANOS
        ping(InboundLimits.MAX_CONTROL_FRAMES)
        now += InboundLimits.WINDOW_NANOS - 1
        source.write(frame(0x82, 1))
        limits.read(Buffer(), 100)
        assertThrows(ProtocolException::class.java) { ping(1) }
    }

    @Test
    fun `the connection has its owner before the caller goes on`() {
        val over = CountDownLatch(1)
        withServer({ over.await() }) { port ->
            val order = CopyOnWriteArrayList<String>()
            // Unconfined, the caller goes on inside the call that resumes it.
            withContext(Dispatchers.Unconfined) {
                OkHttpConnector(OkHttpClient(), "agent").connect("ws://127.0.0.1:$port/", "bearer") {
                    order += "owned"
                    it.abort()
                }
                order += "returned"
            }
            assertEquals(listOf("owned", "returned"), order)
            over.countDown()
        }
    }

    private class FakeWebSocket : WebSocket {
        @Volatile var queued = 0L

        override fun send(bytes: ByteString) = true.also { queued += bytes.size }

        override fun send(text: String) = false

        override fun queueSize() = queued

        override fun close(code: Int, reason: String?) = true

        override fun cancel() = Unit

        override fun request() = Request.Builder().url("http://vm.test/").build()
    }

    private fun opened(webSocket: WebSocket): OkHttpSocket {
        val response = Response.Builder().request(webSocket.request()).protocol(Protocol.HTTP_1_1).code(101).message("").build()
        return OkHttpSocket({}, {}).also { it.onOpen(webSocket, response) }
    }

    @Test
    fun `a send waits while much is unwritten, and no longer than the connection lasts`() = runBlocking {
        val large = ByteArray(OkHttpSocket.MAX_QUEUED_BYTES.toInt() + 1)
        val ends = listOf<suspend (FakeWebSocket, OkHttpSocket) -> Unit>(
            { webSocket, _ -> webSocket.queued-- },
            { _, socket -> socket.abort() },
            { webSocket, socket -> socket.onClosing(webSocket, 1000, "") },
            { webSocket, socket -> socket.onFailure(webSocket, IOException(), null) },
        )
        for (end in ends) {
            val webSocket = FakeWebSocket()
            val socket = opened(webSocket)
            socket.send(large.copyOf(large.size - 1))
            webSocket.queued = 0
            // On this thread, which it must leave to others while it waits.
            val sending = async(start = CoroutineStart.UNDISPATCHED) { socket.send(large) }
            repeat(3) { yield() }
            assertFalse(sending.isCompleted)
            end(webSocket, socket)
            withTimeout(20_000) { sending.await() }
        }
    }

    @Test
    fun `messages nobody takes hold up the reading of more`() = runBlocking {
        val webSocket = FakeWebSocket()
        val socket = opened(webSocket)
        val reading = thread(isDaemon = true) {
            repeat(OkHttpSocket.MAX_INBOUND + 1) { socket.onMessage(webSocket, ByteString.of(it.toByte())) }
        }
        while (reading.state !in setOf(Thread.State.WAITING, Thread.State.TIMED_WAITING, Thread.State.TERMINATED)) {
            Thread.sleep(1)
        }
        assertTrue(reading.isAlive)
        assertEquals(0, socket.receive().single().toInt())
        reading.join(20_000)
        assertFalse(reading.isAlive)
    }

    private fun received(vararg command: Any?): Int {
        PythonTool.requirePackages("cryptography", "websockets")
        return PythonVm("raw" to true).use { vm ->
            runBlocking {
                val socket = connect(vm.port.toInt())
                vm.tell(*command)
                try {
                    withTimeout(20_000) { socket.receive().size }
                } finally {
                    socket.close()
                }
            }
        }
    }

    @Test
    fun `a message of 128 KiB is the largest`() {
        assertEquals(limit.toInt(), received("raw", limit))
        assertEquals(limit.toInt(), received("raw", limit - 300, 300))
        assertThrows(IOException::class.java) { received("raw", limit + 1) }
        assertThrows(IOException::class.java) { received("raw", limit, 1) }
    }

    @Test
    fun `a message too large is refused before it has come`() {
        assertThrows(IOException::class.java) { received("header", 1L shl 30) }
    }

    /** Gives [bytes] in reads of [step] bytes to a limit of 1000. */
    private fun read(bytes: ByteArray, step: Long): Long {
        val source = InboundLimits(Buffer().write(bytes), 1000)
        val sink = Buffer()
        while (source.read(sink, step) != -1L) Unit
        return sink.size
    }

    private fun frame(first: Int, size: Int): ByteArray {
        val length = if (size < 126) byteArrayOf(size.toByte()) else byteArrayOf(126, (size shr 8).toByte(), size.toByte())
        // Were a payload taken for a header, it would be refused: 0xff says masked.
        return byteArrayOf(first.toByte()) + length + ByteArray(size) { -1 }
    }

    @Test
    fun `the size of a message is that of its frames, whatever comes between and however it is read`() {
        val ping = frame(0x89, 125)
        val whole = frame(0x02, 500) + ping + frame(0x00, 400) + ping + frame(0x80, 100)
        val over = frame(0x02, 500) + ping + frame(0x00, 400) + ping + frame(0x80, 101)
        for (step in listOf(1L, 2L, 3L, 7L, 8192L)) {
            assertEquals(3L * whole.size, read(whole + whole + whole, step))
            assertThrows(ProtocolException::class.java) { read(whole + over, step) }
            val negative = byteArrayOf(-126, 127, -1, 0, 0, 0, 0, 0, 0, 0)
            assertThrows(ProtocolException::class.java) { read(whole + negative, step) }
            val masked = byteArrayOf(-126, -127, 0, 0, 0, 0, 0)
            assertThrows(ProtocolException::class.java) { read(masked, step) }
        }
    }
}
