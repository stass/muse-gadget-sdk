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
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The setup service's connection to one phone at a time: the first device that writes to it, until that one leaves,
 * takes too long, or makes way for another device that writes, see [makesWay]. The others' writes are refused and their
 * connections ended; a device that does not write means nothing, because every device the adapter knows shows up here.
 *
 * [events] may be called from any thread. The rest is for the owner's thread, which [scope] runs on. [onLeft] is called
 * when any device left; it runs in the middle of an event, so it must only pass that on. [onLost] gets an exception of
 * the system's that ends the use of Bluetooth.
 */
internal class BleSetupServer(
    private val scope: CoroutineScope,
    private val calls: RadioCalls,
    private val onLeft: () -> Unit,
    private val onLost: (Exception) -> Unit,
    private val log: (String) -> Unit = {},
) : SetupTransport {
    private class Connection(val central: Central, val progress: StateFlow<SetupProgress>) {
        /** Completes with whether the phone was sent the last notification. Null before the first. Only on the owner. */
        @Volatile var outstanding: CompletableDeferred<Boolean>? = null

        val gone = CompletableDeferred<Unit>()

        // Guarded by the lock.

        val prepared = ByteArrayOutputStream()
        var subscription = byteArrayOf(0, 0)
        var deadlines: Job? = null
    }

    private val lock = Any()

    // Guarded by the lock.

    private var phone: Connection? = null
    private var closed = false
    private val mtus = HashMap<Central, Int>()

    /** Those whose connection is being ended, with what gives up on the news of it. Their writes count for nothing. */
    private val leaving = HashMap<Central, Job>()

    /** Those that once took too long in this window. One that comes under a new address is not known again. */
    private val slow = HashSet<Central>()

    /** What a read of TX gives. */
    private var lastSent = ByteArray(0)

    private val serviceAdded = CompletableDeferred<Boolean>()
    @Volatile private lateinit var server: GattServer
    private lateinit var controller: SetupController

    private val phoneNow = MutableStateFlow<StateFlow<SetupProgress>?>(null)

    /** How far the phone has come; null while there is none. */
    val progress: StateFlow<StateFlow<SetupProgress>?> = phoneNow.asStateFlow()

    override val mtu: Int
        get() = synchronized(lock) { phone?.let { mtus[it.central] } ?: BleFraming.DEFAULT_ATT_MTU }

    /** Opens the server and its service. False if the system would not, or did not answer. */
    suspend fun open(radio: SetupRadio, controller: SetupController): Boolean {
        this.controller = controller
        server = calls.call(RadioCalls.OPEN_TIMEOUT_MS, abandoned = { it?.close() }) { radio.openServer(events) }
            ?: return false
        return calls.call { server.addService() } &&
            withTimeoutOrNull(SERVICE_TIMEOUT_MS) { serviceAdded.await() } ?: false
    }

    /** Lets the phone go and closes the server. No event has any effect afterwards. */
    suspend fun close() {
        val left = synchronized(lock) {
            closed = true
            phone.also { phone = null }
        }
        if (!::server.isInitialized) return
        left?.let(::leave)
        calls.finish {
            try {
                left?.let { server.disconnect(it.central) }
            } finally {
                server.close()
            }
        }
    }

    override suspend fun sendPackets(packets: List<ByteArray>) {
        val connection = synchronized(lock) { phone } ?: throw IOException("no phone")
        for (packet in packets) {
            awaitSent(connection)
            send(connection, packet)
        }
    }

    /**
     * Android takes one notification at a time, and drops others without a word. This also waits for one whose sender
     * was cancelled.
     */
    private suspend fun awaitSent(connection: Connection) {
        val outstanding = connection.outstanding ?: return
        if (withTimeoutOrNull(SENT_TIMEOUT_MS) { outstanding.await() } == true) return
        // Part of a message is missing or in doubt, and a phone does not ask for it again.
        if (!connection.gone.isCompleted) {
            log("a notification was not sent")
            cut(connection)
        }
        throw IOException("a notification was not sent")
    }

    private suspend fun send(connection: Connection, packet: ByteArray) {
        repeat(NOTIFY_ATTEMPTS) { attempt ->
            if (attempt > 0) delay(NOTIFY_RETRY_MS)
            // A packet over MTU - 3 bytes can only be a bare error status. Android cuts it short, as BlueZ does; the
            // phone can read the whole of it from TX, as from the ESP32 firmware.
            synchronized(lock) { lastSent = packet }
            // Set first: the callback may be faster than the call's return.
            connection.outstanding = CompletableDeferred()
            // Again, or a phone that left just before that line would be waited for.
            if (connection.gone.isCompleted) throw IOException("the phone left")
            if (taken(connection, packet)) return
            connection.outstanding = null
        }
        log("a notification was refused")
        cut(connection)
        throw IOException("a notification was refused")
    }

    private suspend fun taken(connection: Connection, packet: ByteArray): Boolean = try {
        calls.call { server.notify(connection.central, packet) }
    } catch (error: Exception) {
        currentCoroutineContext().ensureActive()
        failed(error)
        false
    }

    /** Ends the connection there is now, and not one that a phone makes during the delay. */
    override fun disconnect(delayMillis: Long) {
        val connection = synchronized(lock) { phone } ?: return
        scope.launch {
            withTimeoutOrNull(delayMillis) { connection.gone.await() }
            cut(connection)
        }
    }

    private fun cut(connection: Connection) = synchronized(lock) {
        if (!connection.gone.isCompleted) end(connection.central)
    }

    /** Ends a connection, whether or not it is the phone's. With the lock held. */
    private fun end(central: Central) {
        if (closed || central in leaving) return
        calls.post { attempt { server.disconnect(central) } }
        leaving[central] = scope.launch {
            delay(DISCONNECT_TIMEOUT_MS)
            left(central)
            // For a phone that is also bonded for audio, Android may have acted on the classic connection instead.
            val type = try {
                calls.call { server.type(central) }
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                null
            }
            log("the end of a connection was not reported, device type ${type ?: "unknown"}")
        }
    }

    /** [central] has left, as far as is known. */
    private fun left(central: Central) {
        synchronized(lock) {
            leaving.remove(central)
            phone?.takeIf { it.central == central }?.let(::release)
        }
        onLeft()
    }

    private val events = object : GattEvents {
        override fun onServiceAdded(ok: Boolean) {
            serviceAdded.complete(ok)
        }

        override fun onConnected(central: Central) {
            synchronized(lock) {
                // Left from a connection whose end was not reported.
                mtus.remove(central)
                // To end a connection, Android is first asked to connect, and may report just that here.
                if (central !in leaving) phone?.takeIf { it.central == central }?.let(::release)
            }
        }

        override fun onDisconnected(central: Central) {
            synchronized(lock) {
                mtus.remove(central)
                leaving.remove(central)?.cancel()
            }
            left(central)
        }

        override fun onMtu(central: Central, mtu: Int): Unit = synchronized(lock) {
            // It comes before the first write, so before it is known which device is the phone.
            if (!closed) mtus[central] = mtu
        }

        override fun onRead(central: Central, requestId: Int, target: GattTarget, offset: Int) {
            val value = synchronized(lock) {
                val ours = phone?.takeIf { it.central == central }
                when (target) {
                    GattTarget.TX -> if (ours != null) lastSent else ByteArray(0)
                    GattTarget.CCCD -> ours?.subscription ?: byteArrayOf(0, 0)
                    else -> null
                }
            }
            when {
                value == null -> respond(central, requestId, AttStatus.READ_NOT_PERMITTED, offset)
                offset !in 0..value.size -> respond(central, requestId, AttStatus.INVALID_OFFSET, offset)
                else -> respond(central, requestId, AttStatus.SUCCESS, offset, value.copyOfRange(offset, value.size))
            }
        }

        override fun onWrite(central: Central, request: GattWrite) {
            val status = synchronized(lock) { write(central, request) } ?: run {
                releaseIfGone()
                synchronized(lock) { write(central, request) }
            }
            if (request.needsResponse) {
                val answer = status ?: AttStatus.WRITE_NOT_PERMITTED
                respond(central, request.requestId, answer, request.offset, request.value)
            }
            if (status == null) synchronized(lock) { end(central) }
        }

        override fun onExecuteWrite(central: Central, requestId: Int, execute: Boolean) {
            synchronized(lock) {
                val ours = phone?.takeIf { it.central == central } ?: return@synchronized
                val whole = ours.prepared.toByteArray()
                ours.prepared.reset()
                if (execute && whole.isNotEmpty()) controller.onWrite(whole)
            }
            respond(central, requestId, AttStatus.SUCCESS, 0)
        }

        override fun onNotificationSent(central: Central, ok: Boolean) {
            val connection = synchronized(lock) { phone?.takeIf { it.central == central } }
            connection?.outstanding?.complete(ok)
        }
    }

    /** The end of a phone's connection may go unreported. Without this no other could pair in this window. */
    private fun releaseIfGone() {
        val connection = synchronized(lock) { phone } ?: return
        if (attempt { server.isConnected(connection.central) } != false) return
        synchronized(lock) {
            if (phone === connection) mtus.remove(connection.central)
            release(connection)
        }
        onLeft()
    }

    /** The ATT status for a write, or null if it is refused because another device is the phone. */
    private fun write(central: Central, request: GattWrite): Int? {
        val rx = request.target == GattTarget.RX
        if (closed || central in leaving || !rx && request.target != GattTarget.CCCD) {
            return AttStatus.WRITE_NOT_PERMITTED
        }
        val ours = claim(central) ?: return null
        val value = request.value
        if (!rx) {
            if (request.prepared) return AttStatus.REQUEST_NOT_SUPPORTED
            if (request.offset != 0) return AttStatus.INVALID_OFFSET
            if (value.size != 2) return AttStatus.INVALID_LENGTH
            ours.subscription = value.copyOf()
        } else if (request.prepared) {
            if (request.offset != ours.prepared.size()) return AttStatus.INVALID_OFFSET
            if (ours.prepared.size() + value.size > MAX_LONG_WRITE) return AttStatus.INVALID_LENGTH
            ours.prepared.write(value, 0, value.size)
        } else {
            controller.onWrite(value)
        }
        return AttStatus.SUCCESS
    }

    /** The connection of [central] if it is the phone, or becomes it now; null if another device stays the phone. */
    private fun claim(central: Central): Connection? {
        val current = phone
        if (current != null) {
            if (current.central == central) return current
            if (!makesWay(current, central)) return null
            log("another device takes the place of a phone")
            release(current)
            end(current.central)
        }
        lastSent = ByteArray(0)
        return Connection(central, controller.progress).also {
            phone = it
            it.deadlines = scope.launch { expectProgress(it) }
            log("a phone connected")
            phoneNow.value = it.progress
        }
    }

    /**
     * Without a session, a phone makes way for the next. One that took too long before keeps out no other, unless it has
     * sent its tokens by now, and takes no place from one that did not.
     */
    private fun makesWay(current: Connection, next: Central): Boolean {
        val progress = current.progress.value
        return when (current.central) {
            in leaving -> true
            in slow -> progress < SetupProgress.CHECKING
            else -> progress == SetupProgress.NONE && next !in slow
        }
    }

    /** Ends the connection of a phone that takes too long, which would keep out all others. */
    private suspend fun expectProgress(connection: Connection) {
        for ((goal, limitMillis) in DEADLINES) {
            if (withTimeoutOrNull(limitMillis) { connection.progress.first { it >= goal } } == null) {
                log("a phone took too long")
                synchronized(lock) {
                    slow += connection.central
                    if (phone === connection) controller.onTimeout()
                }
                return cut(connection)
            }
        }
    }

    /** With the lock held, so that no write of the next phone gets ahead of the end of this one. */
    private fun release(connection: Connection) {
        if (phone !== connection) return
        phone = null
        leave(connection)
        phoneNow.value = null
    }

    private fun leave(connection: Connection) {
        connection.gone.complete(Unit)
        connection.deadlines?.cancel()
        connection.outstanding?.complete(false)
        controller.onDisconnect()
    }

    private fun respond(central: Central, requestId: Int, status: Int, offset: Int, value: ByteArray? = null) {
        attempt { server.respond(central, requestId, status, offset, value) }
    }

    /** Null if the system threw. */
    private inline fun <T> attempt(call: () -> T): T? = try {
        call()
    } catch (error: Exception) {
        failed(error)
        null
    }

    /** Without its permission nothing here works any more, so that ends the window. */
    private fun failed(error: Exception) {
        log("Bluetooth failed: ${error.javaClass.simpleName}")
        if (error is SecurityException) onLost(error)
    }

    private companion object {
        const val MAX_LONG_WRITE = 512
        const val SERVICE_TIMEOUT_MS = 10_000L

        /** Longer than the 6 s after which a phone's lost connection is reported as such. */
        const val SENT_TIMEOUT_MS = 10_000L
        const val DISCONNECT_TIMEOUT_MS = 5_000L
        const val NOTIFY_ATTEMPTS = 5
        const val NOTIFY_RETRY_MS = 100L

        /**
         * How long a phone may take for each step. A hello follows by itself, so its time is for slow connections. Then
         * a person confirms: a session waits 60 s for that, and this leaves time for a second one. After that a session
         * ends by itself in 120 s, and in another 120 s once it has tokens.
         */
        val DEADLINES = listOf(
            SetupProgress.SESSION to 30_000L, SetupProgress.CONFIRMED to 120_000L, SetupProgress.SAVED to 240_000L,
        )
    }
}
