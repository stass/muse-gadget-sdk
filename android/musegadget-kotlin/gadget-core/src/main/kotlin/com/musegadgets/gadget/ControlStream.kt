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

import java.nio.charset.CharacterCodingException

/** The control stream's messages: JSON objects, each after its length as a little-endian u32. */
internal object ControlStream {
    const val PREFIX_BYTES = 4
    const val MAX_INBOUND_BYTES = 4 * 1024 * 1024

    /** With the length. The VM's limit is 256 KiB, and does not say whether the length counts. */
    const val MAX_OUTBOUND_BYTES = 256 * 1024

    /** Refuses, with an `IllegalArgumentException`, what JSON cannot carry and what is over [MAX_OUTBOUND_BYTES]. */
    fun encode(message: Map<String, Any?>): ByteArray {
        val json = Json.write(message).toByteArray()
        val size = PREFIX_BYTES + json.size
        require(size <= MAX_OUTBOUND_BYTES) { "control message too large: $size bytes" }
        return ByteArray(size) { if (it < PREFIX_BYTES) (json.size shr (8 * it)).toByte() else json[it - PREFIX_BYTES] }
    }
}

/** The VM's control stream cannot be followed any further. */
internal class ControlStreamException(message: String) : Exception(message)

/**
 * Splits what the VM sends on the control stream into messages. [add] each piece of the body, then call [next] until it
 * gives null, handling each message before asking for another: those before a bad length are given first, and only then
 * does [next] throw. Not safe for use from several threads.
 *
 * A message that is not acceptable JSON is dropped, and [onMalformed] gets its size.
 */
internal class ControlStreamDecoder(private val onMalformed: (bytes: Int) -> Unit = {}) {
    private var buffer = ByteArray(0)
    private var start = 0
    private var end = 0
    private var drained = true

    fun add(data: ByteArray) {
        check(drained) { "messages are still waiting" }
        val kept = end - start
        val target = if (kept + data.size <= buffer.size) buffer else ByteArray(maxOf(kept + data.size, 2 * kept))
        if (target !== buffer || start > 0) buffer.copyInto(target, 0, start, end)
        data.copyInto(target, kept)
        buffer = target
        start = 0
        end = kept + data.size
        drained = false
    }

    fun next(): Map<String, Any?>? {
        while (end - start >= ControlStream.PREFIX_BYTES) {
            var length = 0L
            for (i in 3 downTo 0) length = (length shl 8) or (buffer[start + i].toLong() and 0xff)
            // Nothing moves on, so every later call ends here too.
            if (length > ControlStream.MAX_INBOUND_BYTES) throw ControlStreamException("control message too large: $length bytes")
            val from = start + ControlStream.PREFIX_BYTES
            if (length > end - from) break
            start = from + length.toInt()
            if (length > 0) parse(from, start)?.let { return it } // An empty one keeps the connection alive.
        }
        if (start == end) {
            buffer = ByteArray(0)
            start = 0
            end = 0
        }
        drained = true
        return null
    }

    private fun parse(from: Int, to: Int): Map<String, Any?>? {
        val value = try {
            // Text cut in the middle of an emoji must not cost the caller its answer.
            Json.parse(buffer.decodeToString(from, to, throwOnInvalidSequence = true), replaceLoneSurrogates = true)
        } catch (_: JsonException) {
            return null.also { onMalformed(to - from) }
        } catch (_: CharacterCodingException) {
            return null.also { onMalformed(to - from) }
        }
        @Suppress("UNCHECKED_CAST") // The parser makes only String keys.
        return value as? Map<String, Any?>
    }
}
