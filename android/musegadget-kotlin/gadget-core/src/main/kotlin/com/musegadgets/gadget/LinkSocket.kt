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
import java.net.ProtocolException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.toByteString
import okio.ForwardingSource
import okio.Socket
import okio.Source

/** One WebSocket to a VM. */
internal interface LinkSocket {
    /** Throws `IOException` once the connection has ended and every message before that was given. */
    suspend fun receive(): ByteArray

    /** Throws `IOException` if the connection has ended. Waits while much is unwritten, but not past the connection's end. */
    suspend fun send(message: ByteArray)

    /** Closes in good order, or, after a short wait, without. What was received and not yet given is lost. */
    suspend fun close()

    /** Ends the connection now; what is not yet written is lost. [receive] still gives what came before. */
    fun abort()
}

internal fun interface LinkConnector {
    /**
     * Gives the open connection to [own], once, on any thread and before this returns: a returned one would be lost, and
     * stay open, if the caller were cancelled just then. When this is cancelled before that, no connection stays open.
     *
     * Throws [UpgradeRefusedException] for an HTTP answer that is no upgrade, and `IOException` when there is none.
     */
    suspend fun connect(url: String, bearer: String, own: (LinkSocket) -> Unit)
}

internal class UpgradeRefusedException(val status: Int) : IOException("the upgrade was refused: HTTP $status")

/** Opens WebSockets with the settings of [client], which should be the one the gadget's HTTPS calls use. */
internal class OkHttpConnector(
    client: OkHttpClient,
    private val userAgent: String,
    val pingMillis: Long = PING_MILLIS,
    /** Must count the time the device sleeps, or the pings that wake it for a moment look like a flood. */
    private val nanoTime: () -> Long = System::nanoTime,
) : LinkConnector {
    private val client = client.newBuilder()
        // Another origin must not get the bearer.
        .followRedirects(false)
        .followSslRedirects(false)
        .pingInterval(pingMillis, TimeUnit.MILLISECONDS)
        .addInterceptor(::upgrade)
        .build()

    override suspend fun connect(url: String, bearer: String, own: (LinkSocket) -> Unit) {
        val request = Request.Builder().url(url)
            .header("Authorization", "Bearer $bearer")
            .header("User-Agent", userAgent)
            .build()
        suspendCancellableCoroutine { waiting ->
            val socket = OkHttpSocket(own) { error ->
                if (error == null) waiting.resume(Unit) else waiting.resumeWithException(error)
            }
            val webSocket = client.newWebSocket(request, socket)
            waiting.invokeOnCancellation { webSocket.cancel() }
        }
    }

    /**
     * OkHttp reads a message of any size into memory, so its size is checked as it is read from the connection. That
     * needs messages without compression, which OkHttp offers unasked.
     */
    private fun upgrade(chain: Interceptor.Chain): Response {
        val response = chain.proceed(chain.request().newBuilder().removeHeader(EXTENSIONS).build())
        val socket = response.socket ?: return response
        if (response.header(EXTENSIONS) != null) {
            socket.cancel()
            throw ProtocolException("the server uses extensions it was not offered")
        }
        val limited = object : Socket by socket {
            override val source = InboundLimits(socket.source, MAX_MESSAGE_BYTES, nanoTime)
        }
        return response.newBuilder().socket(limited).build()
    }

    companion object {
        const val MAX_MESSAGE_BYTES = 128 * 1024L
        private const val PING_MILLIS = 20_000L
        private const val EXTENSIONS = "Sec-WebSocket-Extensions"
    }
}

/**
 * Reads what a WebSocket server sends, and fails at the header of the frame that takes a message over [maxBytes], or that
 * is one control frame too many: OkHttp keeps a pong for each ping until it is written, however many there are.
 */
internal class InboundLimits(
    source: Source,
    private val maxBytes: Long,
    private val nanoTime: () -> Long = System::nanoTime,
) : ForwardingSource(source) {
    private val header = ByteArray(10)
    private var headerBytes = 0
    private var payloadLeft = 0L
    private var messageBytes = 0L
    private var windowStart = nanoTime()
    private var controlFrames = 0

    override fun read(sink: Buffer, byteCount: Long): Long {
        var at = sink.size
        val read = super.read(sink, byteCount)
        while (at < sink.size) {
            if (payloadLeft > 0) {
                val skipped = minOf(payloadLeft, sink.size - at)
                payloadLeft -= skipped
                at += skipped
            } else {
                header[headerBytes++] = sink[at++]
                if (headerBytes >= 2 && headerBytes == 2 + lengthBytes()) startPayload()
            }
        }
        return read
    }

    private fun lengthBytes(): Int = when (header[1].toInt() and 0x7f) {
        126 -> 2
        127 -> 8
        else -> 0
    }

    private fun startPayload() {
        // OkHttp refuses these too, but only here is it certain that the next header is looked for in the right place.
        if (header[1] < 0) throw ProtocolException("a masked frame from the server")
        var length = 0L
        if (headerBytes == 2) length = header[1].toLong()
        else for (i in 2 until headerBytes) length = (length shl 8) or (header[i].toLong() and 0xff)
        headerBytes = 0
        val opcode = header[0].toInt() and 0xf
        val before = if (opcode == 0) messageBytes else 0
        if (length < 0 || length > maxBytes - before) throw ProtocolException("a WebSocket message over $maxBytes bytes")
        // A control frame may come between the frames of a message, and is no part of it.
        if (opcode < 8) messageBytes = before + length else countControlFrame()
        payloadLeft = length
    }

    private fun countControlFrame() {
        val now = nanoTime()
        if (now - windowStart >= WINDOW_NANOS) {
            windowStart = now
            controlFrames = 0
        }
        if (++controlFrames > MAX_CONTROL_FRAMES) throw ProtocolException("too many control frames")
    }

    companion object {
        /**
         * In one minute an honest server sends about 6: a ping and a pong every 20 s. This leaves room for one that pings
         * every second, and for pings that came all at once after the network was away.
         */
        const val MAX_CONTROL_FRAMES = 120
        const val WINDOW_NANOS = 60_000_000_000L
    }
}

/** Failures are passed on by their class alone: OkHttp's messages can quote what the server sent. */
internal class OkHttpSocket(
    private val own: (LinkSocket) -> Unit,
    /** Called once: with null after [own], or with why there is no connection. */
    private val opened: (IOException?) -> Unit,
) : WebSocketListener(), LinkSocket {
    // When it is full, OkHttp's reading thread waits, and then so does the server.
    private val inbound = Channel<ByteArray>(MAX_INBOUND)
    private val ended = CompletableDeferred<Unit>()
    private val ending = CompletableDeferred<Unit>()

    @Volatile
    private var webSocket: WebSocket? = null

    override fun onOpen(webSocket: WebSocket, response: Response) {
        this.webSocket = webSocket
        own(this)
        opened(null)
    }

    override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
        inbound.trySendBlocking(bytes.toByteArray())
    }

    // Text messages are ignored: the link has none.

    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
        ending.complete(Unit)
        inbound.close(IOException("closed by the server"))
        webSocket.close(NORMAL_CLOSURE, null)
    }

    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
        ending.complete(Unit)
        ended.complete(Unit)
    }

    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
        val error = when (val status = response?.code) {
            null, 101 -> IOException("connection failed (${t.javaClass.simpleName})")
            else -> UpgradeRefusedException(status)
        }
        if (this.webSocket == null) opened(error)
        inbound.close(error)
        ending.complete(Unit)
        ended.complete(Unit)
    }

    override suspend fun receive(): ByteArray = inbound.receive()

    override suspend fun send(message: ByteArray) {
        val webSocket = webSocket
        if (webSocket?.send(message.toByteString()) != true) throw IOException("connection closed")
        // OkHttp only queues it, and does not tell when it is written.
        while (webSocket.queueSize() > MAX_QUEUED_BYTES) {
            if (withTimeoutOrNull(QUEUE_POLL_MILLIS) { ending.await() } != null) return
        }
    }

    override suspend fun close() {
        ending.complete(Unit)
        inbound.cancel()
        webSocket?.close(NORMAL_CLOSURE, null)
        withTimeoutOrNull(CLOSE_MILLIS) { ended.await() }
        abort()
    }

    override fun abort() {
        ending.complete(Unit)
        webSocket?.cancel()
    }

    companion object {
        const val MAX_INBOUND = 16
        const val MAX_QUEUED_BYTES = 16 * 1024L
        private const val QUEUE_POLL_MILLIS = 5L
        private const val NORMAL_CLOSURE = 1000
        private const val CLOSE_MILLIS = 2_000L
    }
}
