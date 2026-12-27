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
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** The type of a command's parameter, and what Muse is told about it. Half a surrogate pair in that is refused. */
public class Param private constructor(internal val type: Type, internal val description: String) {
    internal enum class Type(val wireName: String, val accepts: (Any?) -> Boolean) {
        STRING("string", { it is String }),
        INTEGER("integer", { it is Long || it is BigInteger }),
        // A whole number may be too large for a double.
        NUMBER("number", { it is Number && it.toDouble().isFinite() }),
        BOOLEAN("boolean", { it is Boolean }),
        OBJECT("object", { it is Map<*, *> }),
        ARRAY("array", { it is List<*> }),
        ;

        val withArticle: String get() = if (wireName[0] in "aeiou") "an $wireName" else "a $wireName"
    }

    init {
        require(Json.isWritable(description)) { "a parameter's description has half a surrogate pair" }
    }

    internal fun describe(): Map<String, Any?> = linkedMapOf("type" to type.wireName, "description" to description)

    public companion object {
        @JvmStatic
        public fun string(description: String): Param = Param(Type.STRING, description)

        /** A whole number. `5.0` is not one. */
        @JvmStatic
        public fun integer(description: String): Param = Param(Type.INTEGER, description)

        /** Any number that a `Double` can hold, if not exactly. */
        @JvmStatic
        public fun number(description: String): Param = Param(Type.NUMBER, description)

        @JvmStatic
        public fun boolean(description: String): Param = Param(Type.BOOLEAN, description)

        @JvmStatic
        public fun `object`(description: String): Param = Param(Type.OBJECT, description)

        @JvmStatic
        public fun array(description: String): Param = Param(Type.ARRAY, description)
    }
}

/** What is kept of the parameters that came with a command. */
internal class GivenParams(val declared: Map<String, Any?>, val unknown: Set<String>)

/**
 * One command from Muse. It has the declared parameters only, and each is of its declared type; their values are still a
 * stranger's input. An optional parameter that Muse sent as `null` is absent. The names of undeclared ones are in
 * [unknown].
 *
 * Each getter throws `IllegalArgumentException` for a parameter that is absent, or that it cannot give as its type, such
 * as a whole number that is too large for an `Int`. Unless the handler catches that, Muse is told which parameter it was
 * and why. The `OrNull` getters give null for an absent parameter, and only for that.
 */
public class CommandCall internal constructor(
    public val name: String,
    private val params: Map<String, Any?>,
    /**
     * The names of parameters that Muse sent and the command does not declare, such as a misspelt `colour`: the command
     * runs without them. Tell Muse of them in the result, or it takes them for done. Do not refuse the command for them
     * unless it does harm without them, because a later version of Muse may send more than it does today.
     *
     * Like the values they are a stranger's text. At most 16 are here, each cut after 64 characters, and none that came as
     * `null`.
     */
    public val unknown: Set<String>,
    /** Fetches files from Muse's storage, until the handler returns. */
    public val files: CallFiles,
) {
    public fun string(param: String): String = need(param, stringOrNull(param))

    public fun stringOrNull(param: String): String? = get(param)

    public fun int(param: String): Int = need(param, intOrNull(param))

    public fun intOrNull(param: String): Int? = longOrNull(param)?.let {
        if (it !in Int.MIN_VALUE..Int.MAX_VALUE) throw ParamException("$param is out of range")
        it.toInt()
    }

    public fun long(param: String): Long = need(param, longOrNull(param))

    public fun longOrNull(param: String): Long? = get<Number>(param)?.let {
        it as? Long
            ?: throw ParamException(if (it is BigInteger) "$param is out of range" else "$param must be a whole number")
    }

    public fun double(param: String): Double = need(param, doubleOrNull(param))

    public fun doubleOrNull(param: String): Double? = get<Number>(param)?.toDouble()?.also {
        if (!it.isFinite()) throw ParamException("$param is out of range")
    }

    public fun boolean(param: String): Boolean = need(param, booleanOrNull(param))

    public fun booleanOrNull(param: String): Boolean? = get(param)

    /** Values are maps, lists, strings, booleans, null, and for numbers `Long`, `BigInteger` or `Double`. */
    public fun map(param: String): Map<String, Any?> = need(param, mapOrNull(param))

    public fun mapOrNull(param: String): Map<String, Any?>? = get(param)

    /** Values are as in [map]. */
    public fun list(param: String): List<Any?> = need(param, listOrNull(param))

    public fun listOrNull(param: String): List<Any?>? = get(param)

    private inline fun <reified T : Any> get(param: String): T? {
        val value = params[param] ?: return null
        return value as? T ?: throw ParamException("$param is of another type")
    }

    private fun <T : Any> need(param: String, value: T?): T = value ?: throw ParamException("$param is required")

    public companion object {
        /**
         * Only for an app's own tests: a call to run a handler with, on a device or on a computer, without a gadget.
         *
         * [params] are those that the command declares. Nothing checks them here against a declaration, but the getters give
         * them as they would give Muse's: null is absent, and a whole number is a `Long`. [files] is Muse's storage, each
         * file by its path. Muse does not let the gadget read those in [refusedFiles], and knows no others.
         *
         * @throws IllegalArgumentException if [params] cannot be sent as JSON, or a path is one that no fetch asks Muse for.
         */
        public fun forTest(
            params: Map<String, Any?> = emptyMap(),
            files: Map<String, ByteArray> = emptyMap(),
            refusedFiles: Set<String> = emptySet(),
            unknown: Set<String> = emptySet(),
            name: String = "test.command",
        ): CommandCall {
            val sent = Json.parseObject(Json.write(params))
            return CommandCall(name, sent.filterValues { it != null }, unknown, CallFiles(testStorage(files, refusedFiles)))
        }
    }
}

/** Its message is for Muse. It names a parameter, and never has its value in it. */
internal class ParamException(override val message: String) : IllegalArgumentException(message)

/**
 * Thrown by a command's handler, from however deep, it is the same as [CommandResult.error]: [message] goes to Muse as it
 * is. Write it for Muse to act on. [cause] is told to nobody.
 */
public open class CommandException @JvmOverloads constructor(
    override val message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** What Muse is told about a command that ran. */
public class CommandResult private constructor(
    /** What the command gives Muse, or null if it failed. */
    public val payload: Map<String, Any?>?,
    /** What Muse is told of a command that failed, or null. */
    public val error: String?,
) {
    internal fun message(id: Any?): Map<String, Any?> = linkedMapOf("method" to "link.result", "id" to id) +
        if (error == null) mapOf("ok" to true, "payload" to payload) else mapOf("ok" to false, "error" to error)

    public companion object {
        /**
         * [payload] holds maps with text keys, lists, strings, numbers, booleans and null. Muse gets `command failed`
         * instead of one that holds anything else or is over 256 KiB as JSON.
         */
        @JvmStatic
        @JvmOverloads
        public fun ok(payload: Map<String, Any?> = emptyMap()): CommandResult =
            CommandResult(payload, null)

        /** [message] goes to Muse as it is. */
        @JvmStatic
        public fun error(message: String): CommandResult = CommandResult(null, message)
    }
}

/**
 * Runs a command, on a background thread. The message of a [CommandException] goes to Muse. Any other exception tells it
 * `command failed`, and no more, except for those of the getters of [CommandCall].
 */
public typealias CommandHandler = suspend (CommandCall) -> CommandResult

/** A command as it was declared, or `IllegalArgumentException`. */
internal class Command(
    val name: String,
    private val description: String,
    private val required: Map<String, Param> = emptyMap(),
    private val optional: Map<String, Param> = emptyMap(),
    timeout: Duration = 30.seconds,
    val handler: CommandHandler,
) {
    val timeoutMillis: Long = timeout.inWholeMilliseconds

    init {
        require(name.length <= 64 && NAME.matches(name)) { "a command's name is lowercase words joined by dots" }
        require(RESERVED_PREFIXES.none(name::startsWith)) { "$name starts with a reserved prefix" }
        require(description.isNotBlank()) { "$name has no description" }
        require(Json.isWritable(description)) { "$name's description has half a surrogate pair" }
        require((required.keys + optional.keys).all(Json::isWritable)) { "a parameter of $name has half a surrogate pair" }
        val both = required.keys intersect optional.keys
        require(both.isEmpty()) { "$name has parameters both required and optional: ${both.joinToString()}" }
        require(timeoutMillis in 1..MAX_TIMEOUT_MILLIS) { "$name has a timeout not from 1 ms to 600 s" }
    }

    fun describe(): Map<String, Any?> = linkedMapOf(
        "description" to description,
        "required" to required.mapValues { it.value.describe() },
        "optional" to optional.mapValues { it.value.describe() },
        // Muse waits longer than the command may run, so that a timeout reaches it as an error.
        "timeout_ms" to timeoutMillis + 5_000,
    )

    /**
     * Takes from [params], which may be large, what the command needs. A null one is left out: models write null for "none".
     * The Linux client does that in the commands of its own, but calls it a wrong type in those that an owner adds.
     *
     * An undeclared one is no reason to refuse the command, there or here: whatever Muse adds to its calls must not break
     * the gadgets there are. There nobody hears of it; here the handler gets its name.
     */
    fun take(params: Map<String, Any?>): GivenParams {
        val (declared, others) = params.entries.filter { it.value != null }.partition { it.key in required || it.key in optional }
        // Through UTF-8, which half of a cut surrogate pair does not survive: a result with one could not be sent.
        val unknown = others.take(MAX_UNKNOWN).map { String(it.key.take(MAX_UNKNOWN_CHARS).toByteArray()) }
        return GivenParams(declared.associate { it.toPair() }, unknown.toSet())
    }

    /** What is wrong with the [declared] parameters that came, or null. */
    fun problem(declared: Map<String, Any?>): String? {
        required.keys.find { it !in declared }?.let { return "$it is required" }
        val (name, param) = (required + optional).entries
            .find { (name, param) -> name in declared && !param.type.accepts(declared[name]) } ?: return null
        return "$name must be ${param.type.withArticle}"
    }

    fun call(params: GivenParams, files: CallFiles): CommandCall = CommandCall(name, params.declared, params.unknown, files)

    private companion object {
        const val MAX_TIMEOUT_MILLIS = 600_000L
        const val MAX_UNKNOWN = 16
        const val MAX_UNKNOWN_CHARS = 64
        val NAME = Regex("""[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+""")
        val RESERVED_PREFIXES = listOf("system.", "file.", "device.", "link.")
    }
}
