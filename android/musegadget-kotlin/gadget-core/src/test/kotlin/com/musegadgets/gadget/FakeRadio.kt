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

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Runnable

/** Runs every task at once, where it is dispatched. */
internal object DirectDispatcher : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) = block.run()
}

/** A device's Bluetooth that does what each test wants, wrong things too, with [callback] in place of its threads. */
internal class FakeRadio(private val callback: (() -> Unit) -> Unit = { it() }) : SetupRadio {
    class Advert(val name: String, val onResult: (Int) -> Unit) {
        @Volatile var open = true
    }

    class Response(val central: Central, val requestId: Int, val status: Int, val offset: Int, val value: ByteArray?)

    private val nextNames = ArrayDeque<Pair<Long, String>>()

    var problems = listOf<PairingProblem>()

    /** Every call fails, as when the permission is taken away. */
    @Volatile var denied = false
    @Volatile var on = true

    /** The name now, so with the renames that are due by the clock [now]. Set it to do what a person or another app does. */
    var adapterName: String? = "Kitchen tablet"
        get() = synchronized(nextNames) {
            while (nextNames.isNotEmpty() && nextNames.first().first <= now()) field = nextNames.removeFirst().second
            field
        }
        set(value) = synchronized(nextNames) {
            nextNames.removeAll { it.first <= now() }
            field = value
        }
    val names = mutableListOf<String>()

    /** Puts names in [names] also when they are refused. */
    var countRefused = false

    /** How long a new name takes to show, by the clock [now]. Names asked for take effect in their order. */
    var nameDelay = 0L
    var now: () -> Long = { 0 }

    /** What each attempt to advertise gets; null is no answer. Once empty, all succeed. */
    val advertiseAnswers = ArrayDeque<Int?>()
    val adverts = mutableListOf<Advert>()
    val openAdverts get() = adverts.filter { it.open }

    /** Runs when the server is asked for the service, and says whether it was taken. */
    var addService: (GattEvents) -> Boolean = { it.onServiceAdded(true); true }
    var refusesServer = false
    var beforeServer: () -> Unit = {}
    val servers = mutableListOf<Server>()
    val server get() = servers.last()
    val phone get() = server.events

    private val watchers = mutableSetOf<(Boolean) -> Unit>()
    val watching get() = watchers.size

    /** Runs at each call that may block, except those that answer an event on its own thread. */
    var onCall: () -> Unit = {}

    private fun permitted() {
        if (denied) throw SecurityException("synthetic-b1")
    }

    override fun problems() = if (on) problems else problems + PairingProblem.BluetoothOff

    override fun name(): String? {
        onCall()
        permitted()
        return adapterName
    }

    override fun setName(name: String): Boolean {
        onCall()
        permitted()
        if (!on) return false.also { if (countRefused) names += name }
        names += name
        synchronized(nextNames) { nextNames += now() + nameDelay to name }
        return true
    }

    override fun watch(onChange: (on: Boolean) -> Unit): AutoCloseable {
        onCall()
        watchers += onChange
        return AutoCloseable { onCall(); watchers -= onChange }
    }

    fun turn(on: Boolean) {
        this.on = on
        watchers.toList().forEach { it(on) }
    }

    override fun openServer(events: GattEvents): GattServer? {
        onCall()
        permitted()
        beforeServer()
        return if (refusesServer) null else Server(events).also { servers += it }
    }

    override fun startAdvertising(onResult: (code: Int) -> Unit): AutoCloseable {
        onCall()
        permitted()
        val advert = Advert(checkNotNull(adapterName), onResult).also { adverts += it }
        val answer = if (advertiseAnswers.isEmpty()) SetupRadio.ADVERTISING else advertiseAnswers.removeFirst()
        if (answer != null) callback { onResult(answer) }
        return AutoCloseable { onCall(); advert.open = false }
    }

    inner class Server(val events: GattEvents) : GattServer {
        val responses = mutableListOf<Response>()
        val notified = mutableListOf<Pair<Central, ByteArray>>()
        val disconnected = mutableListOf<Central>()

        /** Says whether Android takes the notification, and tells [events] what the test wants. */
        @Volatile var onNotify: (Central, ByteArray) -> Boolean = { central, _ ->
            callback { events.onNotificationSent(central, true) }
            true
        }
        var reportsDisconnects = true
        var onDisconnect: () -> Unit = {}
        val gone = mutableSetOf<Central>()
        @Volatile var closed = false

        override fun addService(): Boolean {
            onCall()
            return addService(events)
        }

        override fun respond(central: Central, requestId: Int, status: Int, offset: Int, value: ByteArray?) {
            permitted()
            synchronized(responses) { responses += Response(central, requestId, status, offset, value) }
        }

        override fun notify(central: Central, value: ByteArray): Boolean {
            onCall()
            permitted()
            check(!closed) { "notified after the end" }
            synchronized(notified) { notified += central to value }
            return onNotify(central, value)
        }

        /** Runs when it is asked whether a device is connected. */
        var onIsConnected: () -> Unit = {}

        override fun isConnected(central: Central): Boolean {
            onIsConnected()
            return central !in gone
        }

        override fun type(central: Central): Int {
            onCall()
            return 3
        }

        override fun disconnect(central: Central) {
            onCall()
            permitted()
            disconnected += central
            onDisconnect()
            if (reportsDisconnects) callback { events.onDisconnected(central) }
        }

        override fun close() {
            onCall()
            closed = true
        }

        private var lastRequest = 0

        /** One write by [central]; returns its status, or null if there was no answer. */
        fun write(
            central: Central, value: ByteArray, target: GattTarget = GattTarget.RX, prepared: Boolean = false,
            offset: Int = 0, needsResponse: Boolean = true,
        ): Int? {
            val id = ++lastRequest
            events.onWrite(central, GattWrite(id, target, prepared, needsResponse, offset, value))
            return synchronized(responses) { responses.singleOrNull { it.requestId == id }?.status }
        }

        fun read(central: Central, target: GattTarget = GattTarget.TX, offset: Int = 0): Response {
            val id = ++lastRequest
            events.onRead(central, id, target, offset)
            return responses.single { it.requestId == id }
        }
    }
}
