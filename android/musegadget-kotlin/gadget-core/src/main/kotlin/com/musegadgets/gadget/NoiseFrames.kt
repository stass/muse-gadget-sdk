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

/** Splits a message into Noise frames: the plaintext of one Noise message each, numbered and naming their message. */
internal object NoiseFrames {
    const val MAX_CHUNK_BYTES = 65_489
    const val MAX_CHUNKS = 256
    const val MAX_PENDING_MESSAGES = 16
    const val MAX_PENDING_BYTES = 16 * 1024 * 1024
    const val PENDING_MILLIS = 60_000L

    /** [chunkId] tells apart messages whose frames are mixed. */
    fun encode(message: ByteArray, chunkId: Long): List<ByteArray> {
        val total = maxOf(1, (message.size - 1) / MAX_CHUNK_BYTES + 1)
        if (total > MAX_CHUNKS) throw NoiseException("a message of ${message.size} bytes is too large to send")
        return List(total) { index ->
            val from = index * MAX_CHUNK_BYTES
            ProtoWriter()
                .varint(1, chunkId)
                .varint(2, index.toLong())
                .varint(3, total.toLong())
                .bytes(4, message.copyOfRange(from, minOf(from + MAX_CHUNK_BYTES, message.size)))
                .toByteArray()
        }
    }
}

/**
 * Puts the peer's Noise frames back together, in any order and with several messages under way. A message not complete
 * [NoiseFrames.PENDING_MILLIS] after its first frame is forgotten. After any [NoiseException] it must not be used again;
 * [NoiseTransport] sees to that. Not safe for use from several threads.
 *
 * [NoiseFrames.MAX_PENDING_BYTES] is for all messages under way together. The Linux client allows it for each, but no
 * message can reach it in [NoiseFrames.MAX_CHUNKS] frames, so 16 of them could take 256 MiB.
 */
internal class NoiseAssembler(private val clockMillis: () -> Long) {
    private class Pending(total: Int, val startedAt: Long) {
        val chunks = arrayOfNulls<ByteArray>(total)
        var count = 0
        var bytes = 0
    }

    private val pending = HashMap<Long, Pending>()

    /** Adds one frame; returns the message once it is complete. */
    fun add(frame: ByteArray): ByteArray? {
        var chunkId = 0L
        var index = 0L
        var total = 1L
        var payload = ByteArray(0)
        val reader = ProtoReader(frame)
        while (reader.next()) {
            when (reader.field) {
                1 -> chunkId = reader.varint()
                2 -> index = reader.uint32()
                3 -> total = reader.uint32()
                4 -> payload = reader.bytes()
                else -> reader.skip()
            }
        }
        if (total !in 1..NoiseFrames.MAX_CHUNKS) throw NoiseException("invalid chunk count")
        if (index >= total) throw NoiseException("chunk index out of range")
        if (payload.size > NoiseFrames.MAX_CHUNK_BYTES) throw NoiseException("chunk too large")

        val now = clockMillis()
        pending.values.removeAll { now - it.startedAt > NoiseFrames.PENDING_MILLIS }
        val message = pending[chunkId] ?: run {
            if (pending.size >= NoiseFrames.MAX_PENDING_MESSAGES) throw NoiseException("too many messages under way")
            Pending(total.toInt(), now).also { pending[chunkId] = it }
        }
        if (message.chunks.size != total.toInt()) throw NoiseException("chunk count changed")
        if (message.chunks[index.toInt()] != null) throw NoiseException("repeated chunk")
        if (pending.values.sumOf { it.bytes } + payload.size > NoiseFrames.MAX_PENDING_BYTES) {
            throw NoiseException("messages under way are too large")
        }
        message.chunks[index.toInt()] = payload
        message.count++
        message.bytes += payload.size
        if (message.count < message.chunks.size) return null

        pending.remove(chunkId)
        if (message.chunks.size == 1) return payload
        val whole = ByteArray(message.bytes)
        var at = 0
        for (chunk in message.chunks) {
            checkNotNull(chunk).copyInto(whole, at)
            at += chunk.size
        }
        return whole
    }
}
