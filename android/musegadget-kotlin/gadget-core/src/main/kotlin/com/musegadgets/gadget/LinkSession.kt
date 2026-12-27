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

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URLEncoder
import java.util.UUID
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield

/** Why a session ended. */
internal enum class LinkEnd {
    /** The upgrade was refused with 401: the VM's bearer is no longer good. */
    UNAUTHORIZED,

    /** The upgrade or the control stream was refused with 403. */
    FORBIDDEN,

    /** The upgrade was refused with 502, 503 or 504: the VM has no route, as when it is asleep. */
    VM_UNREACHABLE,

    /** Muse refused `link.register`. */
    REGISTRATION_REFUSED,

    /** Muse removed the gadget. [LinkEvents.onUnpaired] was called. */
    UNPAIRED,

    /** The pairing the session was for is no longer the gadget's. */
    PAIRING_GONE,

    /** There was no connection, or no handshake over it. Another HTTP status counts as this too. */
    NETWORK_FAILURE,

    /** The connection was up, and ended or broke the protocol, or `link.register` had no answer in time. */
    CLOSED,
}

/** Called on the session's owner dispatcher, so they must not block, and only while the session's pairing is current. */
internal interface LinkEvents {
    fun onRegistered() {}

    /** At most once, after [onRegistered]. The name is the owner's: not for logs. */
    fun onMuseName(name: String) {}

    /**
     * At once when Muse removes the gadget. Forget the pairing here, but only if it is still [pairingId]: another thread
     * may have replaced it just now.
     */
    fun onUnpaired(pairingId: String) {}
}

/** The bearer is the VM's own, not the device token. Not a data class: its text must never show it. */
internal class LinkTarget(val noiseHost: String, val vmId: String, val bearer: String) {
    val url: String
        get() = "wss://$noiseHost/v1/noise?vm_id=" + URLEncoder.encode(vmId, "UTF-8").replace("+", "%20")
}

/** The `link.register` message. */
internal class LinkRegistration(private val config: GadgetConfig, val nodeId: String, private val commands: CommandRunner) {
    /** What the SDK answers itself. */
    val guide: String? get() = config.guide

    /** Throws `IllegalArgumentException` if it is over the VM's limit for one message. */
    fun encode(requestId: String): ByteArray {
        val listed = LinkedHashMap(commands.describe())
        if (guide != null) listed[GUIDE_COMMAND] = GUIDE_SPEC
        val params = linkedMapOf(
            "node_id" to nodeId,
            "display_name" to config.displayName,
            "platform" to "android",
            "version" to config.version,
            "device_family" to "gadget",
            "model_id" to config.modelId,
            "metadata" to mapOf("model_name" to config.modelName),
            "is_wakeup_supported" to false,
            "commands_v2" to listed,
        )
        return ControlStream.encode(
            linkedMapOf("type" to "req", "id" to requestId, "method" to "link.register", "params" to params),
        )
    }

    companion object {
        const val GUIDE_COMMAND = "device.guide"
        private val GUIDE_SPEC = linkedMapOf(
            "description" to "This device's usage guide (Markdown): what it is, its controls and limits.",
            "required" to emptyMap<String, Any?>(),
            "optional" to emptyMap<String, Any?>(),
        )
    }
}

/** A [LinkSession.request] that got no whole answer. [answered] if what came is not a good answer, however often it is asked. */
internal class LinkRequestException(override val message: String, val answered: Boolean = false) : Exception(message)

/**
 * One connection to the VM, from the upgrade to its end, for the pairing [pairingId].
 *
 * [currentPairing] names the pairing the gadget has now. Once that is another one, or none, nothing more is sent, no
 * command starts, and the session ends. Ids are never used again.
 *
 * All state belongs to [owner], which must run one task at a time and may be shared. [log] gets actions, statuses and
 * command names, never contents.
 */
internal class LinkSession(
    private val target: LinkTarget,
    private val registration: LinkRegistration,
    private val commands: CommandRunner,
    private val pairingId: String,
    private val currentPairing: StateFlow<String?>,
    private val connector: LinkConnector,
    private val owner: CoroutineDispatcher,
    private val events: LinkEvents = object : LinkEvents {},
    private val monotonicMillis: () -> Long = ::monotonicMillis,
    private val log: (String) -> Unit = {},
) {
    class Response(val status: Int, val headers: List<Header>, val body: ByteArray)

    private class PendingResponse(val maxBytes: Int) {
        val whole = CompletableDeferred<Response>()
        var head: VmFrame.Response? = null
        val body = ByteArrayOutputStream()
    }

    private class SessionOverException : Exception("the session is over")

    private val ended = CompletableDeferred<LinkEnd>()
    private val sending = Mutex()
    private val answering = Semaphore(MAX_ANSWERING)
    private val requests = HashMap<Long, PendingResponse>()
    private val registerId = UUID.randomUUID().toString()
    private var used = false
    private var registered = false

    /** Set on the connector's thread. */
    @Volatile private var socket: LinkSocket? = null

    /** Muse removed the gadget. Read on the threads of the commands too. */
    @Volatile private var removed = false
    private var transport: NoiseTransport? = null
    private var controlStream = 0L

    /**
     * Runs the session to its end. Cancel it to stop; it then still closes the connection, for up to 2 s. Once the pairing
     * is gone it does not take that time: what is still to be written must not leave.
     */
    suspend fun run(): LinkEnd = withContext(owner) {
        check(!used) { "a session runs only once" }
        used = true
        coroutineScope {
            val work = launch {
                launch {
                    currentPairing.first { it != pairingId }
                    ended.complete(LinkEnd.PAIRING_GONE)
                }
                ended.complete(serve())
            }
            try {
                ended.await()
            } finally {
                transport = null
                work.cancel()
                requests.values.forEach { it.whole.completeExceptionally(SessionOverException()) }
                // Before the scope waits for the senders, which may be waiting for the connection.
                withContext(NonCancellable) { guarded("closing") { socket?.let { close(it) } } }
            }
        }.also { log("session ended: $it") }
    }

    private suspend fun close(socket: LinkSocket) = coroutineScope {
        val watch = launch(start = CoroutineStart.UNDISPATCHED) {
            if (!removed) currentPairing.first { it != pairingId }
            socket.abort()
        }
        socket.close()
        watch.cancel()
    }

    /**
     * Sends a request without a body on this session. Throws [LinkRequestException] when the answer does not come in
     * time or is over [maxBytes], and when the session is over or ends first. Safe to call from any thread.
     */
    suspend fun request(
        service: Service,
        verb: String,
        path: String,
        headers: List<Header> = emptyList(),
        maxBytes: Int = MAX_RESPONSE_BYTES,
        timeoutMillis: Long = REQUEST_MILLIS,
    ): Response = withContext(owner) {
        val pending = PendingResponse(maxBytes)
        val all = headers + Header("x-request-id", UUID.randomUUID().toString()) + Header("x-app-id", "musegadget")
        var streamId = 0L
        var answered = false
        try {
            send {
                val request = it.request(service, verb, path, all)
                streamId = request.streamId
                requests[streamId] = pending
                request.messages
            }
            withTimeout(timeoutMillis) { pending.whole.await() }.also { answered = true }
        } catch (_: TimeoutCancellationException) {
            // It may be a timeout around this call instead.
            currentCoroutineContext().ensureActive()
            throw LinkRequestException("no answer in time")
        } catch (_: SessionOverException) {
            throw LinkRequestException("the session is over")
        } finally {
            requests.remove(streamId)
            if (streamId != 0L && !answered) withContext(NonCancellable) { reset(service, streamId) }
        }
    }

    private suspend fun reset(service: Service, streamId: Long) = guarded("reset") {
        withTimeoutOrNull(RESET_MILLIS) { send { it.reset(service, streamId, reason = "request ended") } }
    }

    private suspend fun CoroutineScope.serve(): LinkEnd {
        try {
            open()
        } catch (refused: UpgradeRefusedException) {
            log("the VM refused the connection: HTTP ${refused.status}")
            return when (refused.status) {
                401 -> LinkEnd.UNAUTHORIZED
                403 -> LinkEnd.FORBIDDEN
                502, 503, 504 -> LinkEnd.VM_UNREACHABLE
                else -> LinkEnd.NETWORK_FAILURE
            }
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            log("no connection: ${error.javaClass.simpleName}")
            return if (isCurrent()) LinkEnd.NETWORK_FAILURE else LinkEnd.PAIRING_GONE
        }
        launch {
            delay(REGISTER_MILLIS)
            if (registered) return@launch
            log("no answer to link.register")
            ended.complete(if (isCurrent()) LinkEnd.CLOSED else LinkEnd.PAIRING_GONE)
        }
        return try {
            register()
            receiveAll()
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            log("connection ended: ${error.javaClass.simpleName}")
            if (isCurrent()) LinkEnd.CLOSED else LinkEnd.PAIRING_GONE
        }
    }

    private fun isCurrent() = currentPairing.value == pairingId

    /** Whether the session may still send and start commands. */
    private fun mayAct() = !removed && isCurrent()

    private suspend fun open() {
        checkCurrent()
        withTimeout(HANDSHAKE_MILLIS) { connector.connect(target.url, target.bearer) { socket = it } }
        val socket = checkNotNull(socket)
        transport = withTimeout(HANDSHAKE_MILLIS) {
            val handshake = NoiseXxInitiator()
            checkCurrent()
            socket.send(handshake.writeMessage1())
            handshake.readMessage2(socket.receive())
            checkCurrent()
            socket.send(handshake.writeMessage3())
            NoiseTransport(handshake.split(), monotonicMillis)
        }
        log("connected to the VM")
    }

    private fun checkCurrent() {
        if (mayAct()) return
        ended.complete(LinkEnd.PAIRING_GONE)
        throw SessionOverException()
    }

    private suspend fun register() {
        val message = registration.encode(registerId)
        send {
            val request = it.request(Service.GADGET, "POST", "/api/gadget/control", endBody = false)
            controlStream = request.streamId
            request.messages
        }
        sendControl(message)
        log("sent link.register")
    }

    private suspend fun sendControl(message: ByteArray) = send { it.bodyChunk(Service.GADGET, controlStream, message) }

    /**
     * Sends what [seal] makes, all of it or, once the session is over, nothing. The lock comes before the ciphers: they
     * count messages, which must leave in that order. Cancelling does not stop it halfway, for the same reason.
     */
    private suspend fun send(seal: (NoiseTransport) -> List<ByteArray>) = sending.withLock {
        val transport = transport ?: throw SessionOverException()
        checkCurrent()
        val socket = checkNotNull(socket)
        withContext(NonCancellable) {
            try {
                for (message in seal(transport)) {
                    checkCurrent()
                    socket.send(message)
                }
            } catch (error: Exception) {
                log("send failed: ${error.javaClass.simpleName}")
                this@LinkSession.transport = null
                // The session ends when all that was received is read: Muse may have removed the gadget before this.
                socket.abort()
                throw SessionOverException()
            }
        }
    }

    private suspend fun CoroutineScope.receiveAll(): LinkEnd {
        // Apart from the one for sending, which a failed send takes away.
        val transport = transport ?: return LinkEnd.CLOSED
        val decoder = ControlStreamDecoder { log("dropped a malformed control message ($it bytes)") }
        while (true) {
            val frame = transport.receive(checkNotNull(socket).receive())
            // The socket may have more at once, and others need this thread too.
            yield()
            if (!isCurrent()) return LinkEnd.PAIRING_GONE
            if (frame == null) continue
            if (frame.streamId != controlStream) {
                requests[frame.streamId]?.add(frame)
                continue
            }
            val ends = when (frame) {
                is VmFrame.Reset -> {
                    log("the VM reset the control stream")
                    return LinkEnd.CLOSED
                }
                is VmFrame.Response -> {
                    if (frame.status !in 200..299) {
                        log("the VM refused the control stream: HTTP ${frame.status}")
                        return if (frame.status == 403) LinkEnd.FORBIDDEN else LinkEnd.CLOSED
                    }
                    decoder.add(frame.body)
                    frame.endBody
                }
                is VmFrame.BodyChunk -> {
                    decoder.add(frame.data)
                    frame.endBody
                }
            }
            while (true) handle(decoder.next() ?: break)?.let { return it }
            if (ends) return LinkEnd.CLOSED
        }
    }

    /** Gives why the session ends, if this message ends it. */
    private suspend fun CoroutineScope.handle(message: Map<String, Any?>): LinkEnd? {
        // An earlier message of the same frame, or its callback, may have taken long.
        if (!isCurrent()) return LinkEnd.PAIRING_GONE
        when {
            message["id"] == registerId && message["method"] == null -> {
                if (!isFalsy(message["error"]) || message["ok"] == false) {
                    log("link.register refused")
                    return LinkEnd.REGISTRATION_REFUSED
                }
                if (registered) return null
                registered = true
                log("registered with Muse")
                tell("onRegistered") { events.onRegistered() }
                launch { readMuseName() }
            }
            message["event"] == "link.unpaired" || message["event"] == "node.unpaired" -> {
                log("Muse removed this gadget")
                // First, for the callback changes the pairing, which would end the session for that instead.
                ended.complete(LinkEnd.UNPAIRED)
                removed = true
                tell("onUnpaired") { events.onUnpaired(pairingId) }
                return LinkEnd.UNPAIRED
            }
            message["method"] == "link.invoke" -> startInvoke(message)
        }
        return null
    }

    /**
     * Takes from [message] what its answer needs, as the rest may be large and the answer long in coming. Waits while
     * [MAX_ANSWERING] are under way: more than can run or wait for a slot, so the VM is not taking its answers.
     */
    private suspend fun CoroutineScope.startInvoke(message: Map<String, Any?>) {
        val id = message["id"]
        // With a longer one there may be no room even for an error.
        if (isFalsy(id) || Json.write(id).length > MAX_ID_CHARS) return
        // No command has a name that is cut here.
        val command = (message["command"].takeUnless(::isFalsy) ?: "").let { (it as? String)?.take(CommandRunner.MAX_LOGGED_CHARS + 1) }
        @Suppress("UNCHECKED_CAST") // The parser makes only String keys.
        val params = commands.take(command ?: "", message["params"] as? Map<String, Any?> ?: emptyMap())
        val timeoutMillis = timeoutMillis(message["timeout_ms"])
        answering.acquire()
        // At once, so that commands wait for a slot in the order they came.
        launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                invoke(id, command, params, timeoutMillis)
            } catch (_: SessionOverException) {
                log(DROPPED)
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                log("answering failed: ${error.javaClass.simpleName}")
                try {
                    sendControl(ControlStream.encode(CommandRunner.FAILED.message(id)))
                } catch (_: SessionOverException) {
                    log(DROPPED)
                }
            } finally {
                answering.release()
            }
        }
    }

    private suspend fun invoke(id: Any?, command: String?, params: GivenParams, timeoutMillis: Long?) {
        fun encode(result: CommandResult) = ControlStream.encode(result.message(id))

        if (command == null) return sendControl(encode(CommandResult.error("command must be a string")))
        log("invoke ${CommandRunner.printable(command)}")
        val guide = registration.guide
        if (command == LinkRegistration.GUIDE_COMMAND && guide != null) {
            val payload = linkedMapOf("format" to "markdown", "guide" to guide)
            return sendControl(encode(CommandResult.ok(payload)))
        }
        val get: VmGet = { path, headers -> request(Service.DAEMON, "GET", path, headers) }
        commands.run(command, params, timeoutMillis, ::mayAct, get, ::encode, ::sendControl)
    }

    private suspend fun readMuseName() = guarded("reading the Muse's name") {
        val response = request(Service.GADGET, "GET", "/api/gadget/me")
        if (response.status !in 200..299) return@guarded log("no name for the Muse: HTTP ${response.status}")
        val result = Json.parseObject(String(response.body))["result"] as? Map<*, *>
        val name = result?.get("muse_name") as? String
        if (name.isNullOrBlank()) return@guarded log("no name for the Muse in the VM's answer")
        tell("onMuseName") { events.onMuseName(name) }
    }

    private fun PendingResponse.add(frame: VmFrame) {
        fun refuse(why: String, answered: Boolean = true) =
            whole.completeExceptionally(LinkRequestException(why, answered))
        if (whole.isCompleted) return
        val (data, ends) = when (frame) {
            is VmFrame.Reset -> return Unit.also { refuse("the VM reset the request", answered = false) }
            is VmFrame.Response -> {
                if (head != null || frame.status !in 100..599) return Unit.also { refuse("a bad response head") }
                head = frame
                Pair(frame.body, frame.endBody)
            }
            is VmFrame.BodyChunk -> Pair(frame.data, frame.endBody)
        }
        val head = head ?: return Unit.also { refuse("a response body before its head") }
        if (data.size > maxBytes - body.size()) return Unit.also { refuse("a response over $maxBytes bytes") }
        body.write(data, 0, data.size)
        if (ends) whole.complete(Response(head.status, head.headers, body.toByteArray()))
    }

    private inline fun tell(what: String, callback: () -> Unit) {
        if (!isCurrent()) return
        try {
            callback()
        } catch (error: Exception) {
            log("$what failed: ${error.javaClass.simpleName}")
        }
    }

    /** Logs a failure by its class alone: an exception's message may quote what it failed on. */
    private suspend inline fun guarded(what: String, block: () -> Unit) {
        try {
            block()
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            log("$what failed: ${error.javaClass.simpleName}")
        }
    }

    private companion object {
        const val HANDSHAKE_MILLIS = 20_000L
        const val REGISTER_MILLIS = 30_000L
        const val REQUEST_MILLIS = 60_000L
        const val RESET_MILLIS = 1_000L
        const val MAX_RESPONSE_BYTES = 1024 * 1024
        const val MAX_ID_CHARS = 1024
        const val MAX_ANSWERING = CommandRunner.SLOTS + CommandRunner.MAX_WAITING + 60
        const val DROPPED = "a command's result was dropped: the session is over"

        /** What Python takes for false, as the Linux client does with these fields. */
        fun isFalsy(value: Any?): Boolean = when (value) {
            null, false, "", 0L, 0.0, -0.0 -> true
            is Collection<*> -> value.isEmpty()
            is Map<*, *> -> value.isEmpty()
            else -> false
        }

        /** Null for what sets no limit. */
        fun timeoutMillis(value: Any?): Long? = when (value) {
            is BigInteger -> if (value.signum() > 0) Long.MAX_VALUE else null
            is Number -> value.toLong().takeIf { it > 0 }
            else -> null
        }
    }
}
