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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime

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

/** A gadget with everything around it in memory and on the test's virtual clock. */
@OptIn(ExperimentalCoroutinesApi::class)
internal class LinkKeeperHarness(
    private val test: TestScope,
    val store: FakeStore = FakeStore(record().encode()),
    commands: List<Command> = listOf(LinkHarness.lamp()),
) : TokenRefresher, VmApi {
    private val owner = StandardTestDispatcher(test.testScheduler)
    val logged = mutableListOf<String>()
    val network = MutableStateFlow<Long?>(1)
    val states = mutableListOf<GadgetState>()

    /** Everything sent to the API or a VM, with the second it was sent in. */
    val sent = mutableListOf<Pair<Long, String>>()

    var fetch: suspend (accessToken: String) -> FetchAnswer = { FetchAnswer(listOf(vm("vm-1")), 200) }
    var refresh: suspend (refreshToken: String) -> RefreshAnswer = ROTATE
    var wake: suspend () -> WakeAnswer = { WakeAnswer(200) }
    var connect: suspend () -> MemoryVm = { MemoryVm() }
    val vms = mutableListOf<MemoryVm>()

    val keeper = StateKeeper(store, owner, pause = {}, log = { logged += it })
    private val wallSeconds = { SAVED_AT + test.currentTime / 1000 }
    private val rotator = TokenRotator(
        keeper, this, dispatcher = owner, monotonicMillis = { test.currentTime }, wallSeconds = wallSeconds,
        log = { logged += it },
    )
    val link = LinkKeeper(
        LinkHarness.CONFIG, CommandRunner(commands, owner) { logged += it }, keeper, rotator,
        api = this,
        connector = { url, bearer, own ->
            note("connect ${url.substringAfter("://").replace("/v1/noise?vm_id=", " ")} $bearer")
            own(connect().also { vms += it })
        },
        network = network, owner = owner, monotonicMillis = { test.currentTime },
        wakes = WakeRules({ test.currentTime }, { 0.0 }),
        log = { logged += it },
    )

    init {
        test.backgroundScope.launch(owner) { keeper.keepSaved() }
        CoroutineScope(Dispatchers.Unconfined).launch { link.state.collect { states += it } }
    }

    private fun note(what: String) {
        sent += Pair(test.currentTime / 1000, what)
    }

    /** When each request starting with [what] was sent. */
    fun times(what: String): List<Long> = sent.filter { it.second.startsWith(what) }.map { it.first }

    override suspend fun fetchVms(accessToken: String, apiUrlV2: String): FetchAnswer {
        note("fetch $accessToken$apiUrlV2")
        return fetch(accessToken)
    }

    override suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String): WakeAnswer {
        note("wake $vmId $accessToken$apiUrlV2")
        return wake()
    }

    override suspend fun refresh(
        refreshToken: String, deviceId: String, apiUrlV2: String, sdkToken: String?,
    ): RefreshAnswer {
        note("refresh $refreshToken")
        return refresh(refreshToken)
    }

    fun jobs(): Int = link.runs.children.count()

    suspend fun pairWith(pairing: SavedPairing?) = keeper.update { it.copy(pairing = pairing, rotation = null) }

    companion object {
        const val SAVED_AT = 1_000_000L

        val ROTATE: suspend (String) -> RefreshAnswer = {
            val next = it.removePrefix("synthetic-r").toInt() + 1
            RefreshAnswer(TokenPair("synthetic-a$next", "synthetic-r$next"), 200)
        }

        fun vm(id: String, bearer: String = "bearer-$id") = Vm("wss://x.test", bearer, "", id, false)

        fun pairing(id: String = "p-1", token: Int = 0) = SavedPairing(
            id, "gadget-000001", "synthetic-a$token", "synthetic-r$token", "Sam", "", "", null, SAVED_AT, "none",
        )

        fun record(pairing: SavedPairing? = pairing()) = GadgetRecord(Identity("02:00:00:00:00:01"), pairing = pairing)

        suspend fun never(): Nothing = awaitCancellation()
    }
}
