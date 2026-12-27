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

import java.math.BigInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Runs the gadget's commands, at most [SLOTS] at once. A gadget has one, which outlives its sessions: a handler is not
 * stopped by the end of the session that started it, and holds its slot until it returns, even past its timeout. Others
 * wait for a slot, but no more than [MAX_WAITING]. Those with parameters over [SMALL_BYTES] have [MAX_WAITING_BYTES]
 * between them, or one waits whatever its size. So they never take the places of all: at least half are for small ones.
 *
 * [pool] must have more threads than [SLOTS], for handlers that block. [log] gets names and outcomes, never values, from
 * any thread.
 */
internal class CommandRunner(
    commands: List<Command> = emptyList(),
    pool: CoroutineDispatcher = Dispatchers.IO,
    /** Must count the time the device sleeps, or a command runs long after it timed out. */
    private val monotonicMillis: () -> Long = ::monotonicMillis,
    private val log: (String) -> Unit = {},
) {
    @Volatile
    private var commands = emptyMap<String, Command>()
    private val scope = CoroutineScope(SupervisorJob() + pool)
    private val slots = Semaphore(SLOTS)
    private val waitingRoom = Any()
    private var waiting = 0

    /** Of the large ones. */
    private var waitingBytes = 0L

    init {
        commands.forEach(::declare)
    }

    /** Not while a session is under way: Muse is told the commands only when it starts. */
    fun declare(command: Command) = synchronized(this) {
        require(command.name !in commands) { "two commands have the same name" }
        commands = commands + (command.name to command)
    }

    /** The commands for `commands_v2` in `link.register`. */
    fun describe(): Map<String, Any?> = commands.mapValues { it.value.describe() }

    /** What [run] needs of [params]. Keep only this while the command waits: the rest may be large. */
    fun take(name: String, params: Map<String, Any?>): GivenParams =
        commands[name]?.take(params) ?: GivenParams(emptyMap(), emptySet())

    /**
     * Runs one command and gives its result, through [encode], which may refuse one by throwing, to [send]. Sends nothing
     * if [mayStart] said no: it is asked on the handler's thread right before the handler starts. Cancelling this while it
     * waits for a slot gives up the command. The handler's [CommandCall.files] read through [get].
     *
     * The time limit counts from this call. A command that finds too many waiting is answered `busy`. A handler's result
     * keeps the slot until [send] returns, so there are never more than [SLOTS] of them in memory.
     */
    suspend fun <T : Any> run(
        name: String,
        params: GivenParams,
        timeoutMillis: Long?,
        mayStart: () -> Boolean,
        get: VmGet,
        encode: (CommandResult) -> T,
        send: suspend (T) -> Unit,
    ) {
        val command = commands[name] ?: return send(encode(CommandResult.error("unknown command")))
        val arrived = monotonicMillis()
        if (params.unknown.isNotEmpty()) log("$name has unknown parameters: ${params.unknown.joinToString(transform = ::printable)}")
        command.problem(params.declared)?.let {
            log("$name refused")
            return send(encode(CommandResult.error(it)))
        }
        val limitMillis = minOf(command.timeoutMillis, timeoutMillis ?: Long.MAX_VALUE)
        if (!slots.tryAcquire()) {
            waitForSlot(params.declared, limitMillis)?.let {
                log("$name not run: $it")
                return send(encode(CommandResult.error(it)))
            }
        }
        val answer = CompletableDeferred<T?>()
        val sent = Job()
        fun passedMillis() = monotonicMillis() - arrived
        fun finish(result: CommandResult, how: String) {
            var outcome = how
            val encoded = try {
                encode(result)
            } catch (error: Exception) {
                outcome = "failed (${error.javaClass.simpleName})"
                encode(FAILED)
            }
            if (answer.complete(encoded)) log("$name $outcome in ${passedMillis()} ms")
        }
        scope.launch {
            if (!mayStart()) {
                log("$name not run: its pairing is gone")
                answer.complete(null)
                return@launch
            }
            val leftMillis = limitMillis - passedMillis()
            if (leftMillis <= 0) return@launch finish(CommandResult.error(TIMEOUT), "not run: timed out")
            val handler = coroutineContext.job
            val files = CallFiles(get, log)
            val timer = launch {
                delay(leftMillis)
                finish(CommandResult.error(TIMEOUT), "timed out")
                files.close()
                handler.cancel()
            }
            try {
                val result = command.handler(command.call(params, files))
                finish(result, if (result.error == null) "ok" else "failed")
            } catch (error: Throwable) { // Errors too: what Muse sends must not be able to end the app.
                val told = when (error) {
                    is CommandException -> CommandResult.error(error.message)
                    is ParamException -> CommandResult.error(error.message)
                    else -> FAILED
                }
                finish(told, "failed (${error.javaClass.simpleName})")
            }
            timer.cancel()
            files.close()
            sent.join()
        }.invokeOnCompletion { slots.release() }
        try {
            answer.await()?.let { send(it) }
        } finally {
            sent.complete()
        }
    }

    /** Gives null once the caller holds a slot, or else what to answer. */
    private suspend fun waitForSlot(params: Map<String, Any?>, limitMillis: Long): String? {
        val bytes = weigh(params).let { if (it <= SMALL_BYTES) 0 else it }
        synchronized(waitingRoom) {
            if (waiting == MAX_WAITING || waitingBytes > 0 && bytes > MAX_WAITING_BYTES - waitingBytes) return BUSY
            waiting++
            waitingBytes += bytes
        }
        // The time may run out, or the caller be cancelled, when the slot was just given.
        var holds = false
        try {
            withTimeoutOrNull(limitMillis) {
                slots.acquire()
                holds = true
            }
        } catch (cancelled: CancellationException) {
            if (holds) slots.release()
            throw cancelled
        } finally {
            synchronized(waitingRoom) {
                waiting--
                waitingBytes -= bytes
            }
        }
        return if (holds) null else TIMEOUT
    }

    companion object {
        const val SLOTS = 4
        const val MAX_WAITING = 256
        const val MAX_WAITING_BYTES = 1024 * 1024L
        const val SMALL_BYTES = 8 * 1024L
        private const val BUSY = "busy"
        private const val TIMEOUT = "timeout"
        val FAILED = CommandResult.error("command failed")
        const val MAX_LOGGED_CHARS = 64

        /** Muse's own text, in a form that cannot look like another line of the log. */
        fun printable(text: String): String =
            text.take(MAX_LOGGED_CHARS).map { if (it in ' '..'~') it else '?' }.joinToString("")

        /** About how much memory a value from JSON takes. */
        private fun weigh(value: Any?): Long = when (value) {
            is String -> 48L + 2L * value.length
            is BigInteger -> 64L + value.bitLength() / 8
            is Map<*, *> -> 64L + value.entries.sumOf { (key, item) -> 48L + weigh(key) + weigh(item) }
            is List<*> -> 64L + value.sumOf { 8L + weigh(it) }
            else -> 24L
        }
    }
}
