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

import java.math.BigDecimal
import java.math.BigInteger
import java.math.MathContext
import java.math.RoundingMode

/** Text that is not acceptable JSON, or a value that JSON cannot carry. */
internal class JsonException(message: String) : IllegalArgumentException(message)

/**
 * JSON as plain Kotlin values: `Map<String, Any?>`, `List<Any?>`, `String`, `Boolean`, `null`, and for numbers `Long`,
 * `BigInteger` (whole numbers outside `Long`) or `Double`.
 *
 * [write] gives the bytes Python's `json.dumps(value, separators=(",", ":"))` gives, which is what the Linux client
 * sends. [parse] accepts what `json.loads` accepts, except values that are not JSON or could not be written back: NaN
 * and the infinities, numbers too large for a double, lone surrogates, and nesting deeper than [MAX_DEPTH].
 */
internal object Json {
    const val MAX_DEPTH = 64

    /** Python's own limit; it also bounds the time spent on one number, which grows with its length squared. */
    const val MAX_INTEGER_DIGITS = 4300

    /** With [replaceLoneSurrogates] they become U+FFFD instead of being refused. */
    fun parse(text: String, replaceLoneSurrogates: Boolean = false): Any? = Parser(text, replaceLoneSurrogates).document()

    /** The object in [text]; anything else is refused. */
    fun parseObject(text: String): Map<String, Any?> {
        val value = parse(text)
        if (value !is Map<*, *>) throw JsonException("not an object")
        @Suppress("UNCHECKED_CAST") // The parser makes only String keys.
        return value as Map<String, Any?>
    }

    fun write(value: Any?): String = StringBuilder().also { write(it, value, 0) }.toString()

    private fun write(out: StringBuilder, value: Any?, depth: Int) {
        when (value) {
            null -> out.append("null")
            is Boolean -> out.append(value)
            is String -> writeString(out, value)
            is Byte, is Short, is Int, is Long, is BigInteger -> out.append(value)
            is Float -> out.append(formatDouble(value.toString().toDouble()))
            is Double -> out.append(formatDouble(value))
            is Map<*, *> -> {
                checkDepth(depth + 1)
                out.append('{')
                var first = true
                for ((key, item) in value) {
                    if (!first) out.append(',')
                    first = false
                    writeString(out, key as? String ?: throw JsonException("a key that is not a string"))
                    out.append(':')
                    write(out, item, depth + 1)
                }
                out.append('}')
            }
            is List<*> -> {
                checkDepth(depth + 1)
                out.append('[')
                value.forEachIndexed { i, item ->
                    if (i > 0) out.append(',')
                    write(out, item, depth + 1)
                }
                out.append(']')
            }
            else -> throw JsonException("cannot write a ${value.javaClass.name}")
        }
    }

    private fun writeString(out: StringBuilder, text: String) {
        checkSurrogates(text) { loneSurrogate() }
        out.append('"')
        for (c in text) {
            when (c) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                '\b' -> out.append("\\b")
                '\u000c' -> out.append("\\f")
                in ' '..'~' -> out.append(c)
                else -> {
                    out.append("\\u")
                    for (shift in intArrayOf(12, 8, 4, 0)) out.append(HEX[(c.code shr shift) and 0xf])
                }
            }
        }
        out.append('"')
    }

    /** Python's `repr`: the shortest digits that read back as the same double. */
    private fun formatDouble(value: Double): String {
        if (value.isNaN() || value.isInfinite()) throw JsonException("not a finite number")
        if (value == 0.0) return if (1.0 / value < 0) "-0.0" else "0.0"
        // Double.toString is not the shortest before JDK 19, nor on Android.
        val exact = BigDecimal(value)
        val shortest = (1..17).firstNotNullOf { precision ->
            // Below a power of two doubles are closer together, so there the nearest digits can miss where the next
            // ones up do not.
            sequenceOf(RoundingMode.HALF_EVEN, RoundingMode.UP)
                .map { exact.round(MathContext(precision, it)) }
                .find { it.toDouble() == value }
        }
        val digits = shortest.unscaledValue().abs().toString().trimEnd('0')
        val exponent = shortest.precision() - shortest.scale() - 1
        val sign = if (value < 0) "-" else ""
        val body = when {
            exponent < -4 || exponent >= 16 -> {
                val fraction = if (digits.length > 1) "." + digits.substring(1) else ""
                val size = Math.abs(exponent).toString().padStart(2, '0')
                "${digits[0]}${fraction}e${if (exponent < 0) "-" else "+"}$size"
            }
            exponent < 0 -> "0." + "0".repeat(-exponent - 1) + digits
            digits.length <= exponent + 1 -> digits.padEnd(exponent + 1, '0') + ".0"
            else -> digits.substring(0, exponent + 1) + "." + digits.substring(exponent + 1)
        }
        return sign + body
    }

    private fun checkDepth(depth: Int) {
        if (depth > MAX_DEPTH) throw JsonException("nested too deeply")
    }

    private fun loneSurrogate(): Nothing = throw JsonException("a lone surrogate")

    /** Whether [write] takes [text]: it has no half of a surrogate pair alone. */
    fun isWritable(text: String): Boolean {
        checkSurrogates(text) { return false }
        return true
    }

    private inline fun checkSurrogates(text: CharSequence, onLone: (Int) -> Unit) {
        var i = 0
        while (i < text.length) {
            if (text[i].isSurrogate()) {
                val paired = text[i].isHighSurrogate() && i + 1 < text.length && text[i + 1].isLowSurrogate()
                if (paired) i++ else onLone(i)
            }
            i++
        }
    }

    private const val HEX = "0123456789abcdef"

    /** Messages name a position and never quote the text, which may hold a token. */
    private class Parser(private val text: String, private val replaceLoneSurrogates: Boolean) {
        private var at = 0

        fun document(): Any? {
            val value = value(0)
            skipSpace()
            if (at != text.length) fail("text after the value")
            return value
        }

        private fun value(depth: Int): Any? {
            skipSpace()
            return when (peek()) {
                '{' -> objectValue(depth + 1)
                '[' -> arrayValue(depth + 1)
                '"' -> string()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> number()
            }
        }

        private fun objectValue(depth: Int): Map<String, Any?> {
            checkDepth(depth)
            at++
            val map = LinkedHashMap<String, Any?>()
            skipSpace()
            if (accept('}')) return map
            while (true) {
                skipSpace()
                if (peek() != '"') fail("expected a key")
                val key = string()
                skipSpace()
                if (!accept(':')) fail("expected ':'")
                map[key] = value(depth) // A repeated key: the last one counts, as in Python.
                skipSpace()
                if (accept('}')) return map
                if (!accept(',')) fail("expected ',' or '}'")
            }
        }

        private fun arrayValue(depth: Int): List<Any?> {
            checkDepth(depth)
            at++
            val list = ArrayList<Any?>()
            skipSpace()
            if (accept(']')) return list
            while (true) {
                list.add(value(depth))
                skipSpace()
                if (accept(']')) return list
                if (!accept(',')) fail("expected ',' or ']'")
            }
        }

        private fun string(): String {
            at++
            val out = StringBuilder()
            while (true) {
                val c = peek() ?: fail("unterminated string")
                at++
                when {
                    c == '"' -> break
                    c == '\\' -> out.append(escape())
                    c < ' ' -> fail("a control character in a string")
                    else -> out.append(c)
                }
            }
            checkSurrogates(out) { if (replaceLoneSurrogates) out.setCharAt(it, '\ufffd') else loneSurrogate() }
            return out.toString()
        }

        private fun escape(): Char {
            val c = peek() ?: fail("unterminated string")
            at++
            return when (c) {
                '"', '\\', '/' -> c
                'b' -> '\b'
                'f' -> '\u000c'
                'n' -> '\n'
                'r' -> '\r'
                't' -> '\t'
                'u' -> {
                    var code = 0
                    repeat(4) {
                        val digit = when (val h = peek()) {
                            in '0'..'9' -> h!! - '0'
                            in 'a'..'f' -> h!! - 'a' + 10
                            in 'A'..'F' -> h!! - 'A' + 10
                            else -> fail("bad \\u escape")
                        }
                        code = code * 16 + digit
                        at++
                    }
                    code.toChar()
                }
                else -> fail("bad escape")
            }
        }

        private fun number(): Number {
            val start = at
            accept('-')
            val whole = at
            if (!accept('0')) digits()
            val wholeDigits = at - whole
            var isWhole = true
            if (accept('.')) {
                isWhole = false
                digits()
            }
            if (peek() == 'e' || peek() == 'E') {
                isWhole = false
                at++
                if (!accept('+')) accept('-')
                digits()
            }
            val literal = text.substring(start, at)
            if (isWhole) {
                if (wholeDigits > MAX_INTEGER_DIGITS) fail("a number too long")
                return literal.toLongOrNull() ?: BigInteger(literal)
            }
            val value = literal.toDouble()
            if (value.isInfinite()) fail("a number too large")
            return value
        }

        private fun digits() {
            val start = at
            while (peek() in '0'..'9') at++
            if (at == start) fail("expected a value")
        }

        private fun literal(word: String, value: Any?): Any? {
            if (!text.startsWith(word, at)) fail("expected a value")
            at += word.length
            return value
        }

        private fun skipSpace() {
            while (at < text.length && (text[at] == ' ' || text[at] == '\t' || text[at] == '\n' || text[at] == '\r')) at++
        }

        private fun peek(): Char? = if (at < text.length) text[at] else null

        private operator fun CharRange.contains(c: Char?): Boolean = c != null && c >= first && c <= last

        private fun accept(c: Char): Boolean {
            if (peek() != c) return false
            at++
            return true
        }

        private fun fail(what: String): Nothing = throw JsonException("$what at character $at")
    }
}
