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

/** The VM's services. A request, and everything sent later on its stream, names the same one. */
internal enum class Service(val code: Int) {
    DAEMON(0),
    SENTINEL(1),
    VAULT(2),
    AUTHD(3),

    /** The Gadget API, which the control stream uses. */
    GADGET(6),
}

internal enum class ResetCode(val code: Int) {
    UNSPECIFIED(0),
    CANCELLED(1),
    TIMEOUT(2),
    PROTOCOL_ERROR(3),
    REFUSED_STREAM(4),
    INTERNAL_ERROR(5),
    SERVICE_UNAVAILABLE(6),
}

internal class Header(val key: String, val value: String)

/** What the VM sent on one stream. None of these has a `toString` that shows its contents. */
internal sealed class VmFrame {
    abstract val streamId: Long

    class Response(
        override val streamId: Long,
        val status: Int,
        val headers: List<Header>,
        val body: ByteArray,
        val endBody: Boolean,
    ) : VmFrame()

    class BodyChunk(override val streamId: Long, val data: ByteArray, val endBody: Boolean) : VmFrame()

    class Reset(override val streamId: Long, val code: ResetCode, val reason: String) : VmFrame()
}

/** The messages inside Noise frames: a ServiceRequest to the VM, a ServiceResponse from it, each around a ServiceFrame. */
internal object Envelope {
    /** The Linux client has no such limit, but an empty header is 2 bytes here and many times that in memory. */
    const val MAX_HEADERS = 1024

    fun request(
        service: Service, streamId: Long, verb: String, path: String, headers: List<Header>, body: ByteArray, endBody: Boolean,
    ): ByteArray {
        val request = ProtoWriter().string(1, verb).string(2, path)
        for (header in headers) request.message(3, ProtoWriter().string(1, header.key).string(2, header.value))
        return serviceRequest(service, streamId, 2, request.bytes(4, body).bool(5, endBody))
    }

    fun bodyChunk(service: Service, streamId: Long, data: ByteArray, endBody: Boolean): ByteArray =
        serviceRequest(service, streamId, 4, ProtoWriter().bytes(1, data).bool(2, endBody))

    fun reset(service: Service, streamId: Long, code: ResetCode, reason: String): ByteArray =
        serviceRequest(service, streamId, 5, ProtoWriter().varint(1, code.code.toLong()).string(2, reason))

    private fun serviceRequest(service: Service, streamId: Long, field: Int, content: ProtoWriter): ByteArray {
        val frame = ProtoWriter().varint(1, streamId).message(field, content).toByteArray()
        return ProtoWriter().varint(1, service.code.toLong()).bytes(2, frame).toByteArray()
    }

    /** Null for a frame of a kind this version does not know. Of a repeated field the last one counts. */
    fun decode(message: ByteArray): VmFrame? {
        var payload: ProtoReader? = null
        val response = ProtoReader(message)
        while (response.next()) if (response.field == 1) payload = response.message() else response.skip()
        val frame = payload ?: throw NoiseException("empty service response")
        if (!frame.next()) throw NoiseException("empty service response")

        var streamId = 0L
        var content: ((Long) -> VmFrame)? = null
        do {
            when (frame.field) {
                1 -> streamId = frame.varint()
                2 -> throw NoiseException("a request from the VM")
                3 -> content = response(frame.message())
                4 -> content = bodyChunk(frame.message())
                5 -> content = reset(frame.message())
                else -> frame.skip()
            }
        } while (frame.next())
        return content?.invoke(streamId)
    }

    // The stream id may come after the content, so each of these waits for it.

    private fun response(reader: ProtoReader): (Long) -> VmFrame {
        var status = 0
        val headers = ArrayList<Header>()
        var body = ByteArray(0)
        var endBody = false
        while (reader.next()) {
            when (reader.field) {
                1 -> status = reader.int32()
                2 -> {
                    if (headers.size == MAX_HEADERS) throw NoiseException("too many headers")
                    headers.add(header(reader.message()))
                }
                3 -> body = reader.bytes()
                4 -> endBody = reader.bool()
                else -> reader.skip()
            }
        }
        return { VmFrame.Response(it, status, headers, body, endBody) }
    }

    private fun header(reader: ProtoReader): Header {
        var key = ""
        var value = ""
        while (reader.next()) {
            when (reader.field) {
                1 -> key = reader.string()
                2 -> value = reader.string()
                else -> reader.skip()
            }
        }
        return Header(key, value)
    }

    private fun bodyChunk(reader: ProtoReader): (Long) -> VmFrame {
        var data = ByteArray(0)
        var endBody = false
        while (reader.next()) {
            when (reader.field) {
                1 -> data = reader.bytes()
                2 -> endBody = reader.bool()
                else -> reader.skip()
            }
        }
        return { VmFrame.BodyChunk(it, data, endBody) }
    }

    private fun reset(reader: ProtoReader): (Long) -> VmFrame {
        var code = ResetCode.UNSPECIFIED
        var reason = ""
        while (reader.next()) {
            when (reader.field) {
                1 -> {
                    val number = reader.int32()
                    code = ResetCode.values().find { it.code == number } ?: throw NoiseException("unknown reset code")
                }
                2 -> reason = reader.string()
                else -> reader.skip()
            }
        }
        return { VmFrame.Reset(it, code, reason) }
    }
}
