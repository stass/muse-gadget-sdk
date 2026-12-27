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

import java.security.SecureRandom

/** Does not count time spent in Android's deep sleep; `SystemClock.elapsedRealtime` does. */
internal fun monotonicMillis(): Long = System.nanoTime() / 1_000_000

/**
 * Requests to the VM and its answers, over the ciphers of one Noise session. Every `ByteArray` in a result or a parameter
 * named `message` is one binary WebSocket message.
 *
 * Messages must be sent in the order they were made here, all of them, and received ones passed to [receive] in the order
 * they came: the ciphers count them. Any failure, in either direction, ends the transport, and it then refuses
 * everything. Not safe for use from several threads.
 */
internal class NoiseTransport(
    private val ciphers: NoiseCiphers,
    clockMillis: () -> Long = ::monotonicMillis,
    private val newChunkId: () -> Long = SecureRandom()::nextLong,
) {
    class Request(val streamId: Long, val messages: List<ByteArray>)

    private val assembler = NoiseAssembler(clockMillis)
    private var nextStreamId = 1L
    private var dead = false

    /** Opens a stream. Without [endBody] the body goes on in [bodyChunk]. */
    fun request(
        service: Service,
        verb: String,
        path: String,
        headers: List<Header> = emptyList(),
        body: ByteArray = ByteArray(0),
        endBody: Boolean = true,
    ): Request = guarded {
        val streamId = nextStreamId++
        Request(streamId, seal(Envelope.request(service, streamId, verb, path, headers, body, endBody)))
    }

    fun bodyChunk(service: Service, streamId: Long, data: ByteArray, endBody: Boolean = false): List<ByteArray> =
        guarded { seal(Envelope.bodyChunk(service, streamId, data, endBody)) }

    fun reset(
        service: Service, streamId: Long, code: ResetCode = ResetCode.CANCELLED, reason: String = "",
    ): List<ByteArray> = guarded { seal(Envelope.reset(service, streamId, code, reason)) }

    /** Null when [message] completes nothing, or something of a kind this version does not know. */
    fun receive(message: ByteArray): VmFrame? =
        guarded { assembler.add(ciphers.receive.decrypt(message))?.let(Envelope::decode) }

    private fun seal(envelope: ByteArray): List<ByteArray> =
        NoiseFrames.encode(envelope, newChunkId()).map { ciphers.send.encrypt(it) }

    private inline fun <T> guarded(action: () -> T): T {
        if (dead) throw NoiseException("transport is dead after a failure")
        dead = true // Until the action has succeeded.
        return action().also { dead = false }
    }
}
