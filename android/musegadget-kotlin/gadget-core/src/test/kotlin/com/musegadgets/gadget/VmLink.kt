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

/** The VM's side of the link, after the handshake. [ciphers] are the VM's. */
internal class VmLink(private val ciphers: NoiseCiphers) {
    class Received(
        val service: Service,
        val kind: String,
        val streamId: Long,
        val verb: String = "",
        val path: String = "",
        val headers: List<Header> = emptyList(),
        val body: ByteArray = ByteArray(0),
        val end: Boolean = false,
        val resetCode: Int = 0,
        val reason: String = "",
    )

    private val assembler = NoiseAssembler { 0 }

    fun sealFrame(frame: ByteArray): ByteArray = ciphers.send.encrypt(frame)

    fun seal(envelope: ByteArray, chunkId: Long = 1): List<ByteArray> = NoiseFrames.encode(envelope, chunkId).map(::sealFrame)

    fun receive(message: ByteArray): Received? = assembler.add(ciphers.receive.decrypt(message))?.let(::request)

    private fun request(envelope: ByteArray): Received {
        val outer = fields(ProtoReader(envelope), varints = setOf(1))
        val service = Service.values().first { it.code.toLong() == (outer[1]?.single() ?: 0L) }
        val frame = fields(ProtoReader(outer.getValue(2).single() as ByteArray), varints = setOf(1))
        val streamId = frame[1]?.single() as Long? ?: 0
        val kind = (frame.keys - 1).single()
        val varints = mapOf(2 to setOf(5), 4 to setOf(2), 5 to setOf(1)).getValue(kind)
        val content = fields(ProtoReader(frame.getValue(kind).single() as ByteArray), varints)
        fun bytes(field: Int) = content[field]?.single() as ByteArray? ?: ByteArray(0)
        fun text(field: Int) = String(bytes(field))
        return when (kind) {
            2 -> Received(
                service, "request", streamId, text(1), text(2),
                content[3].orEmpty().map { header ->
                    val parts = fields(ProtoReader(header as ByteArray), emptySet())
                    fun part(field: Int) = String(parts[field]?.single() as ByteArray? ?: ByteArray(0))
                    Header(part(1), part(2))
                },
                bytes(4), 5 in content,
            )
            4 -> Received(service, "body_chunk", streamId, body = bytes(1), end = 2 in content)
            else -> Received(
                service, "reset", streamId, resetCode = (content[1]?.single() as Long? ?: 0).toInt(), reason = text(2),
            )
        }
    }

    private fun fields(reader: ProtoReader, varints: Set<Int>): Map<Int, List<Any>> {
        val found = LinkedHashMap<Int, MutableList<Any>>()
        while (reader.next()) {
            found.getOrPut(reader.field) { ArrayList() }.add(if (reader.field in varints) reader.varint() else reader.bytes())
        }
        return found
    }

    companion object {
        fun response(
            streamId: Long,
            status: Int,
            headers: List<Header> = emptyList(),
            body: ByteArray = ByteArray(0),
            end: Boolean = false,
        ): ByteArray {
            val response = ProtoWriter().varint(1, status.toLong())
            for (header in headers) response.message(2, ProtoWriter().string(1, header.key).string(2, header.value))
            return envelope(ProtoWriter().varint(1, streamId).message(3, response.bytes(3, body).bool(4, end)))
        }

        fun bodyChunk(streamId: Long, data: ByteArray, end: Boolean = false): ByteArray =
            envelope(ProtoWriter().varint(1, streamId).message(4, ProtoWriter().bytes(1, data).bool(2, end)))

        fun reset(streamId: Long, code: Int, reason: String): ByteArray =
            envelope(ProtoWriter().varint(1, streamId).message(5, ProtoWriter().varint(1, code.toLong()).string(2, reason)))

        fun envelope(frame: ProtoWriter): ByteArray = ProtoWriter().bytes(1, frame.toByteArray()).toByteArray()
    }
}
