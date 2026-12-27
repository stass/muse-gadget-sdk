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

/**
 * Chunked framing for messages larger than one BLE packet: `0xFE`, chunk index, total chunks, then a fragment. A packet
 * that does not start with `0xFE` is a complete message.
 */
internal object BleFraming {
    const val CHUNK_MAGIC: Byte = 0xFE.toByte()
    const val HEADER_BYTES = 3
    const val MAX_PACKET_BYTES = 160
    const val MAX_CHUNKS = 255
    const val MAX_MESSAGE_BYTES = 8192
    const val DEFAULT_ATT_MTU = 23

    /** Splits [data] into packets that each fit one notification at [mtu]. */
    fun encode(data: ByteArray, mtu: Int = DEFAULT_ATT_MTU): List<ByteArray> {
        // Below 7 no fragment would fit; Bluetooth's own minimum is 23.
        val notifyMax = minOf(if (mtu > HEADER_BYTES + 3) mtu - 3 else DEFAULT_ATT_MTU - 3, MAX_PACKET_BYTES)
        val usable = notifyMax - HEADER_BYTES
        val total = maxOf(1, (data.size + usable - 1) / usable)
        require(total <= MAX_CHUNKS) { "message needs $total chunks (max $MAX_CHUNKS)" }
        return List(total) { i ->
            byteArrayOf(CHUNK_MAGIC, i.toByte(), total.toByte()) +
                data.copyOfRange(i * usable, minOf((i + 1) * usable, data.size))
        }
    }
}

/**
 * Puts chunked writes back together, strictly in order. Index 0, or a change in the total, starts a new message. A chunk
 * out of order or a message over [maxBytes] discards what has been collected. Not safe for use from several threads.
 */
internal class ChunkAssembler(private val maxBytes: Int = BleFraming.MAX_MESSAGE_BYTES) {
    private val buffer = java.io.ByteArrayOutputStream()
    private var total = 0
    private var next = 0

    fun reset() {
        buffer.reset()
        total = 0
        next = 0
    }

    /** Adds one write; returns the message once it is complete. */
    fun feed(packet: ByteArray): ByteArray? {
        if (packet.size < BleFraming.HEADER_BYTES || packet[0] != BleFraming.CHUNK_MAGIC) return packet.copyOf()
        val index = packet[1].toInt() and 0xff
        val packetTotal = packet[2].toInt() and 0xff
        val size = packet.size - BleFraming.HEADER_BYTES
        if (index == 0 || packetTotal != total) {
            reset()
            total = packetTotal
        }
        if (index != next || index >= total || buffer.size() + size > maxBytes) {
            reset()
            return null
        }
        buffer.write(packet, BleFraming.HEADER_BYTES, size)
        next = index + 1
        if (next < total) return null
        return buffer.toByteArray().also { reset() }
    }
}
