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

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.concurrent.thread
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals

/** tools/vm.py, under way. */
internal class PythonVm(vararg options: Pair<String, Any?>) : AutoCloseable {
    private val process = PythonTool.start("vm.py", Json.write(mapOf(*options)))
    private val toVm = process.outputStream.bufferedWriter()
    private val events = LinkedBlockingQueue<Map<String, Any?>>()
    private val reader = thread(isDaemon = true) {
        process.inputStream.bufferedReader().forEachLine { events.add(Json.parseObject(it)) }
        events.add(mapOf("event" to "exit"))
    }
    val port: Long = next("listening")["port"] as Long

    fun tell(vararg command: Any?) {
        toVm.write(Json.write(command.toList()) + "\n")
        toVm.flush()
    }

    fun invoke(id: Any?, command: Any?, params: Any? = emptyMap<String, Any?>(), vararg more: Pair<String, Any?>) =
        tell("send", invocation(id, command, params, *more))

    /** The next event, which must be a [kind]. */
    fun next(kind: String): Map<String, Any?> {
        val event = checkNotNull(events.poll(20, TimeUnit.SECONDS)) { "no $kind from the VM" }
        check(event["event"] == kind) { "expected $kind, not $event" }
        return event
    }

    /** The events up to the next [kind], and that one. */
    fun until(kind: String): List<Map<String, Any?>> {
        val passed = ArrayList<Map<String, Any?>>()
        do {
            passed += checkNotNull(events.poll(20, TimeUnit.SECONDS)) { "no $kind from the VM" }
            check(passed.last()["event"] != "exit") { "the VM ended before $kind" }
        } while (passed.last()["event"] != kind)
        return passed
    }

    /** What came on the control stream, less what every result has. */
    fun nextResult(): Map<String, Any?> {
        @Suppress("UNCHECKED_CAST")
        val message = next("message")["message"] as Map<String, Any?>
        check(message["method"] == "link.result") { "not a result: $message" }
        return message - "method"
    }

    /** Every event until the VM has stopped. */
    fun rest(): List<Map<String, Any?>> {
        close()
        return events.toList().dropLast(1)
    }

    override fun close() {
        runCatching { toVm.close() }
        if (!process.waitFor(20, TimeUnit.SECONDS)) process.destroyForcibly()
        reader.join()
    }

    companion object {
        fun invocation(id: Any?, command: Any?, params: Any? = emptyMap<String, Any?>(), vararg more: Pair<String, Any?>) =
            mapOf("method" to "link.invoke", "id" to id, "command" to command, "params" to params) + more
    }
}

/** Has the value of [real], but does not tell of its changes: a session that has not heard yet. */
@OptIn(ExperimentalForInheritanceCoroutinesApi::class)
internal class Unheard(private val real: StateFlow<String?>) : StateFlow<String?> by real {
    override suspend fun collect(collector: FlowCollector<String?>): Nothing {
        collector.emit(real.value)
        awaitCancellation()
    }
}

/** Runs tasks elsewhere, but keeps those that come while it is [held]. */
internal class HeldDispatcher : CoroutineDispatcher() {
    private val kept = LinkedBlockingQueue<Runnable>()
    @Volatile var held = true

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        if (held) kept += block else Dispatchers.Default.dispatch(context, block)
    }

    /** Waits until a task was kept, then lets all run. */
    fun release() {
        val first = checkNotNull(kept.poll(20, TimeUnit.SECONDS)) { "nothing was dispatched" }
        held = false
        for (task in listOf(first) + kept) Dispatchers.Default.dispatch(EmptyCoroutineContext, task)
    }
}

/** A gadget with a [PythonVm] to connect to, over OkHttp on loopback. */
internal class LinkHarness(
    private val vm: PythonVm,
    commands: List<Command> = listOf(lamp()),
    unheard: Boolean = false,
    pool: CoroutineDispatcher = Dispatchers.IO,
    wrap: (LinkSocket) -> LinkSocket = { it },
) : LinkEvents {
    @OptIn(ExperimentalCoroutinesApi::class)
    val owner = Dispatchers.Default.limitedParallelism(1)
    val pairing = MutableStateFlow<String?>("pairing-1")
    val logged = CopyOnWriteArrayList<String>()
    val told = LinkedBlockingQueue<String>()
    val connects = AtomicInteger()
    var afterConnect: () -> Unit = {}
    @Volatile var onLog: (String) -> Unit = {}

    /** Whether [onUnpaired] changes the pairing. */
    var forgets = true
    private val log = { line: String ->
        logged += line
        onLog(line)
    }
    private val runner = CommandRunner(commands, pool, log = log)
    val session = LinkSession(
        target = LinkTarget("vm.test", "vm 1&x'é/$VM_SECRET", BEARER),
        registration = LinkRegistration(CONFIG, "gadget-000001", runner),
        commands = runner,
        pairingId = "pairing-1",
        currentPairing = if (unheard) Unheard(pairing) else pairing,
        connector = { url, bearer, own ->
            connects.incrementAndGet()
            val local = url.replace("wss://vm.test/", "ws://127.0.0.1:${vm.port}/")
            OkHttpConnector(client, "agent/1").connect(local, bearer) { own(wrap(it)) }
            afterConnect()
        },
        owner = owner,
        events = this,
        log = log,
    )

    override fun onRegistered() { told += "registered" }

    override fun onMuseName(name: String) { told += "name $name" }

    override fun onUnpaired(pairingId: String) {
        told += "unpaired $pairingId"
        if (forgets) pairing.compareAndSet(pairingId, null)
    }

    fun start(scope: CoroutineScope): Deferred<LinkEnd> = scope.async(Dispatchers.Default) { session.run() }

    /** Reads the VM's events up to the point where the session is registered and has asked for the Muse's name. */
    fun awaitRegistered() {
        for (kind in listOf("upgrade", "handshake", "request", "register", "request")) vm.next(kind)
    }

    fun awaitNamed() = assertEquals(
        listOf("registered", "name Mia's Muse"), List(2) { told.poll(20, TimeUnit.SECONDS) },
    )

    fun awaitLog(count: Int, start: String) {
        val deadline = System.nanoTime() + 20_000_000_000
        while (logged.count { it.startsWith(start) } < count) {
            check(System.nanoTime() < deadline) { "not logged $count times: $start" }
            Thread.sleep(2)
        }
    }

    companion object {
        const val BEARER = "bearer-secret"
        const val VM_SECRET = "vm-secret"
        const val PARAM = "param-secret"
        const val PAYLOAD = "payload-secret"
        const val THROWN = "thrown-secret"
        private val SECRETS = listOf(BEARER, VM_SECRET, PARAM, PAYLOAD, THROWN, "vm_id", "Mia")

        val client = OkHttpClient()

        /** The same as DEVICE in tools/vm.py. */
        val CONFIG = GadgetConfig(
            modelId = "acme-lamp", modelName = "Acme Lamp", displayName = "Desk lamp \uD83D\uDCA1", version = "1.0.0",
            dataNotice = "It is a lamp.", guide = "# Acme Lamp\n\nA lamp.",
        )

        fun lamp(handler: CommandHandler = { CommandResult.ok(mapOf("on" to it.boolean("on"))) }) = Command(
            "lamp.set", "Switch the lamp.",
            required = mapOf("on" to Param.boolean("true for on.")),
            optional = mapOf("brightness" to Param.integer("1 to 100.")),
            timeout = 5.seconds, handler = handler,
        )

        fun leaks(logged: List<String>): List<String> = logged.filter { line -> SECRETS.any { it in line } }
    }
}
