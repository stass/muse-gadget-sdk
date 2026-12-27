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
import java.nio.charset.CharacterCodingException

/** Writes the fields of one protobuf message. As in proto3, a field with its default value is left out. */
internal class ProtoWriter {
    private val out = ByteArrayOutputStream()

    /** Negative values are written as 64 bits, which is right for int32 and int64. */
    fun varint(field: Int, value: Long): ProtoWriter = apply {
        if (value != 0L) {
            raw((field.toLong() shl 3) or Proto.VARINT.toLong())
            raw(value)
        }
    }

    fun bool(field: Int, value: Boolean): ProtoWriter = varint(field, if (value) 1 else 0)

    fun bytes(field: Int, value: ByteArray): ProtoWriter = apply { if (value.isNotEmpty()) delimited(field, value) }

    fun string(field: Int, value: String): ProtoWriter = apply {
        try {
            bytes(field, value.encodeToByteArray(throwOnInvalidSequence = true))
        } catch (_: CharacterCodingException) {
            throw NoiseException("text with a lone surrogate")
        }
    }

    /** Written even when it is empty: its presence says something. */
    fun message(field: Int, value: ProtoWriter): ProtoWriter = apply { delimited(field, value.toByteArray()) }

    fun toByteArray(): ByteArray = out.toByteArray()

    private fun delimited(field: Int, value: ByteArray) {
        raw((field.toLong() shl 3) or Proto.DELIMITED.toLong())
        raw(value.size.toLong())
        out.write(value, 0, value.size)
    }

    private fun raw(value: Long) {
        var rest = value
        while (rest and 0x7fL.inv() != 0L) {
            out.write((rest.toInt() and 0x7f) or 0x80)
            rest = rest ushr 7
        }
        out.write(rest.toInt())
    }
}

/**
 * Reads the fields of one protobuf message: call [next], then the one function that suits [field]. A nested [message] is
 * read in place, not copied. Anything malformed is a [NoiseException].
 */
internal class ProtoReader private constructor(private val data: ByteArray, private var at: Int, private val end: Int) {
    constructor(data: ByteArray) : this(data, 0, data.size)

    private var wireType = 0

    var field = 0
        private set

    /** Moves to the next field; false at the end of the message. */
    fun next(): Boolean {
        if (at == end) return false
        val key = raw()
        val number = key ushr 3
        if (number !in 1..Proto.MAX_FIELD || number in Proto.RESERVED_FIELDS) fail("invalid field number")
        field = number.toInt()
        wireType = (key and 7).toInt()
        return true
    }

    /** All 64 bits; a value over the int64 range is negative. */
    fun varint(): Long {
        expect(Proto.VARINT)
        return raw()
    }

    fun int32(): Int = varint().let { if (it.toInt().toLong() == it) it.toInt() else fail("int32 out of range") }

    fun uint32(): Long = varint().also { if (it ushr 32 != 0L) fail("uint32 out of range") }

    fun bool(): Boolean = varint() != 0L

    fun bytes(): ByteArray = delimited { from, to -> data.copyOfRange(from, to) }

    fun message(): ProtoReader = delimited { from, to -> ProtoReader(data, from, to) }

    fun string(): String = delimited { from, to ->
        try {
            data.decodeToString(from, to, throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            fail("invalid UTF-8")
        }
    }

    fun skip() {
        when (wireType) {
            Proto.VARINT -> raw()
            Proto.FIXED64 -> advance(8)
            Proto.DELIMITED -> advance(raw())
            Proto.FIXED32 -> advance(4)
            else -> fail("invalid wire type")
        }
    }

    private inline fun <T> delimited(read: (from: Int, to: Int) -> T): T {
        expect(Proto.DELIMITED)
        val from = advance(raw())
        return read(from, at)
    }

    /** Returns where the skipped bytes start. */
    private fun advance(size: Long): Int {
        if (size < 0 || size > end - at) fail("truncated field")
        return at.also { at += size.toInt() }
    }

    private fun raw(): Long {
        var value = 0L
        for (shift in 0..63 step 7) {
            if (at == end) fail("truncated varint")
            val byte = data[at++].toLong()
            if (shift == 63 && byte !in 0..1) break
            value = value or ((byte and 0x7f) shl shift)
            if (byte >= 0) return value
        }
        fail("malformed varint")
    }

    private fun expect(type: Int) {
        if (wireType != type) fail("field $field has the wrong wire type")
    }

    private fun fail(what: String): Nothing = throw NoiseException(what)
}

private object Proto {
    const val VARINT = 0
    const val FIXED64 = 1
    const val DELIMITED = 2
    const val FIXED32 = 5
    const val MAX_FIELD = (1L shl 29) - 1
    val RESERVED_FIELDS = 19000L..19999L
}
