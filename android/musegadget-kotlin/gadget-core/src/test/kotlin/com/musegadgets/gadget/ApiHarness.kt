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
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import javax.net.ServerSocketFactory
import javax.net.ssl.SSLContext
import kotlin.concurrent.thread
import org.junit.Assume.assumeTrue

/** tools/api.py: the Linux client's own answers. */
internal object PythonApi {
    private val python = System.getProperty("python")

    fun ask(vararg questions: Pair<String, Any?>): Map<String, Any?> {
        assumeUsable()
        val process = start(File(System.getProperty("tools"), "api.py").path)
        val watchdog = thread(isDaemon = true) {
            if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        process.outputStream.use { it.write(Json.write(mapOf(*questions)).toByteArray()) }
        val answer = process.inputStream.bufferedReader().readText()
        check(process.waitFor() == 0) { "tools/api.py failed" }
        watchdog.join()
        return Json.parseObject(answer)
    }

    private fun assumeUsable() {
        val usable = try {
            start("-c", "import cryptography, websockets").waitFor() == 0
        } catch (_: IOException) {
            false
        }
        if (usable) return
        val message = "$python cannot run tools/api.py. Set MUSEGADGET_PYTHON to a Python with cryptography and websockets."
        check(System.getProperty("ci") != "true") { message }
        System.err.println("SKIPPED: $message")
        assumeTrue(message, false)
    }

    private fun start(vararg arguments: String): Process {
        val builder = ProcessBuilder(python, *arguments).redirectError(ProcessBuilder.Redirect.INHERIT)
        builder.environment()["PYTHONPATH"] = System.getProperty("linuxSource")
        builder.environment()["PYTHONDONTWRITEBYTECODE"] = "1"
        return builder.start()
    }
}

/** An HTTP server that answers each request with the bytes [answer] gives, then closes the connection. */
internal class LoopbackServer(
    tls: SSLContext? = null,
    private val answer: (Request) -> ByteArray,
) : Closeable {
    /** [headers] have lower-case names. */
    class Request(val method: String, val target: String, val headers: Map<String, String>, val body: String) {
        val bearer: String get() = headers["authorization"].orEmpty().removePrefix("Bearer ")
    }

    private val socket = (tls?.serverSocketFactory ?: ServerSocketFactory.getDefault())
        .createServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    private val open = CopyOnWriteArrayList<Socket>()
    val requests = CopyOnWriteArrayList<Request>()
    val url = "${if (tls == null) "http" else "https"}://127.0.0.1:${socket.localPort}"
    val port get() = socket.localPort

    init {
        thread(isDaemon = true) {
            while (true) {
                val connection = try { socket.accept() } catch (_: IOException) { return@thread }
                open += connection
                thread(isDaemon = true) {
                    try { connection.use(::serve) } catch (_: IOException) { }
                }
            }
        }
    }

    private fun serve(connection: Socket) {
        val input = connection.getInputStream().buffered()
        val (method, target) = (input.line() ?: return).split(' ')
        val headers = generateSequence { input.line()?.takeIf { it.isNotEmpty() } }
            .associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
        val body = ByteArray(headers["content-length"]?.toInt() ?: 0)
        var read = 0
        while (read < body.size) read += input.read(body, read, body.size - read).also { if (it < 0) return }
        val request = Request(method, target, headers, String(body))
        requests += request
        connection.getOutputStream().write(answer(request))
    }

    private fun InputStream.line(): String? {
        val line = StringBuilder()
        while (true) {
            val c = read()
            if (c < 0) return null
            if (c == '\n'.code) return line.toString().trimEnd('\r')
            line.append(c.toChar())
        }
    }

    override fun close() {
        socket.close()
        open.forEach { it.close() }
    }

    companion object {
        fun response(status: Int, body: String = "", vararg headers: String): ByteArray =
            response(status, body.toByteArray(), *headers)

        fun response(status: Int, body: ByteArray, vararg headers: String): ByteArray =
            (listOf("HTTP/1.1 $status Status", "Content-Length: ${body.size}") + headers)
                .joinToString("") { it + "\r\n" }.plus("\r\n").toByteArray() + body
    }
}
