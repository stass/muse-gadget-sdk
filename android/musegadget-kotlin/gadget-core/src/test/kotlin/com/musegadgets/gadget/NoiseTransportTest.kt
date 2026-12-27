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

import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NoiseTransportTest {
    private val vectors = Vectors.own("link.json")

    @Test
    fun `what the gadget sends equals the Python client's`() {
        val steps = vectors.objects("sent")
        assertEquals(12 + ResetCode.values().size, steps.size)
        val chunkIds = steps.map { it.long("chunk_id") }.iterator()
        val (gadget, vm) = link(chunkIds::next)
        for (step in steps) {
            val body = step.body()
            assertShown(step.any("body"), body)
            val service = Service.valueOf(step.text("service").uppercase())
            val stream = step.long("stream")
            val messages = when (val op = step.text("op")) {
                "request" -> when {
                    step.text("path") == "/" -> gadget.request(service, "GET", "/") // The defaults.
                    else -> gadget.request(
                        service, step.text("verb"), step.text("path"), step.headers(), body, step.getValue("end") as Boolean,
                    )
                }.also { assertEquals(stream, it.streamId) }.messages
                "body_chunk" -> gadget.bodyChunk(service, stream, body, step.getValue("end") as Boolean)
                "reset" -> when {
                    step.text("code_name") == "CANCELLED" && step.text("reason") == "" -> gadget.reset(service, stream)
                    else -> gadget.reset(service, stream, ResetCode.valueOf(step.text("code_name")), step.text("reason"))
                }
                else -> error(op)
            }
            val expected = step.objects("messages")
            assertEquals(expected.size, messages.size)
            expected.zip(messages).forEach { (shown, message) -> assertShown(shown, message) }

            val got = messages.map(vm::receive).also { assertTrue(it.dropLast(1).all { early -> early == null }) }.last()!!
            assertEquals(service, got.service)
            assertEquals(step.text("op"), got.kind)
            assertEquals(stream, got.streamId)
            assertArrayEquals(body, got.body)
            assertEquals(step["end"] ?: false, got.end)
            assertEquals(step["verb"] ?: "", got.verb)
            assertEquals(step["path"] ?: "", got.path)
            assertEquals(step["headers"] ?: emptyList<Any>(), got.headers.map { listOf(it.key, it.value) })
            assertEquals(step["code"] ?: 0L, got.resetCode.toLong())
            assertEquals(step["reason"] ?: "", got.reason)
        }
        assertEquals(3, steps[4].objects("messages").size)
    }

    @Test
    fun `what the VM sends is read as the Python client reads it`() {
        val answers = vectors.objects("received")
        assertEquals(8, answers.size)
        val (gadget, vm) = link()
        for (answer in answers) {
            @Suppress("UNCHECKED_CAST")
            val frame = answer["frame"] as Map<String, Any?>?
            val envelope = when (frame?.text("kind")) {
                null -> VmLink.envelope(ProtoWriter().varint(1, 9))
                "response" -> VmLink.response(
                    frame.long("stream"), frame.long("status").toInt(), frame.headers(), frame.body(),
                    frame.getValue("end") as Boolean,
                )
                "body_chunk" -> VmLink.bodyChunk(frame.long("stream"), frame.body(), frame.getValue("end") as Boolean)
                else -> VmLink.reset(frame.long("stream"), frame.long("code").toInt(), frame.text("reason"))
            }
            val messages = vm.seal(envelope, answer.long("chunk_id"))
            val expected = answer.objects("messages")
            assertEquals(expected.size, messages.size)
            expected.zip(messages).forEach { (shown, message) -> assertShown(shown, message) }

            val got = messages.map(gadget::receive)
            assertTrue(got.dropLast(1).all { it == null })
            assertEquals(frame, described(got.last()))
        }
    }

    @Test(timeout = 60_000)
    fun `damaged envelopes are refused exactly when the Python client refuses them`() {
        val cases = vectors.objects("envelopes")
        assertEquals(400, cases.size)
        for (case in cases) {
            val (gadget, vm) = link()
            val message = vm.seal(case.hex("data")).single()
            if ("refused" in case) {
                assertThrows(case.text("data"), NoiseException::class.java) { gadget.receive(message) }
                assertDead(gadget)
            } else {
                assertEquals(case.text("data"), case["frame"], described(gadget.receive(message)))
            }
        }
    }

    @Test
    fun `a message in chunks arrives under the real clock`() {
        val (_, vm) = link()
        val gadget = NoiseTransport(NoiseCiphers(NoiseCipher(vectors.hex("gadget_key")), NoiseCipher(vectors.hex("vm_key"))))
        val body = ByteArray(NoiseFrames.MAX_CHUNK_BYTES)
        val (first, second) = vm.seal(VmLink.response(1, 200, body = body))
        assertNull(gadget.receive(first))
        Thread.sleep(5)
        assertArrayEquals(body, (gadget.receive(second) as VmFrame.Response).body)

        val start = monotonicMillis()
        Thread.sleep(20)
        assertTrue(monotonicMillis() - start in 20..5_000)
        assertEquals(60_000L, NoiseFrames.PENDING_MILLIS)
        assertEquals(262_144, ControlStream.MAX_OUTBOUND_BYTES)
    }

    @Test
    fun `a truncated message ends the transport`() {
        val (gadget, vm) = link()
        val message = vm.seal(VmLink.reset(1, 1, "")).single()
        assertEquals("decrypt failed", refusal { gadget.receive(message.copyOf(message.size - 1)) })
        assertDead(gadget)
    }

    @Test
    fun `a frame truncated before it was sealed ends the transport`() {
        val frame = NoiseFrames.encode(VmLink.response(1, 200, body = byteArrayOf(1)), 1).single()
        for (size in 1 until frame.size) {
            val (gadget, vm) = link()
            refusal { gadget.receive(vm.sealFrame(frame.copyOf(size))) }
            assertDead(gadget)
        }
    }

    @Test
    fun `messages out of order end the transport`() {
        val (gadget, vm) = link()
        vm.seal(VmLink.reset(1, 1, ""))
        assertEquals("decrypt failed", refusal { gadget.receive(vm.seal(VmLink.reset(1, 1, "")).single()) })
        assertDead(gadget)
    }

    @Test
    fun `a request too large to send ends the transport`() {
        val (gadget, _) = link()
        val limit = NoiseFrames.MAX_CHUNKS * NoiseFrames.MAX_CHUNK_BYTES
        val largest = gadget.request(Service.DAEMON, "POST", "/", body = ByteArray(limit - 64))
        assertEquals(NoiseFrames.MAX_CHUNKS, largest.messages.size)
        refusal { gadget.request(Service.DAEMON, "POST", "/", body = ByteArray(limit)) }
        assertDead(gadget)
    }

    @Test
    fun `text that is not Unicode is not sent`() {
        val (gadget, _) = link()
        assertEquals("text with a lone surrogate", refusal { gadget.request(Service.DAEMON, "GET", "/\ud800") })
    }

    @Test
    fun `the header limit`() {
        fun response(count: Int) = VmLink.response(1, 200, List(count) { Header("", "") })
        val (gadget, vm) = link()
        val got = gadget.receive(vm.seal(response(Envelope.MAX_HEADERS)).single()) as VmFrame.Response
        assertEquals(Envelope.MAX_HEADERS, got.headers.size)
        val tooMany = vm.seal(response(Envelope.MAX_HEADERS + 1)).single()
        assertEquals("too many headers", refusal { gadget.receive(tooMany) })
    }

    @Test
    fun `the clock reaches the assembler`() {
        var now = 0L
        val (gadget, vm) = link(clock = { now })
        val (first, last) = vm.seal(VmLink.bodyChunk(1, ByteArray(NoiseFrames.MAX_CHUNK_BYTES)))
        gadget.receive(first)
        now = NoiseFrames.PENDING_MILLIS + 1
        assertNull(gadget.receive(last))
        assertNotNull(gadget.receive(vm.seal(VmLink.reset(1, 1, ""), chunkId = 2).single()))
    }

    @Test
    fun `chunk ids are random`() {
        val gadget = NoiseTransport(NoiseCiphers(NoiseCipher(ByteArray(32)), NoiseCipher(ByteArray(32))))
        val reader = NoiseCipher(ByteArray(32))
        val ids = List(8) {
            val frame = ProtoReader(reader.decrypt(gadget.reset(Service.DAEMON, 1).single()))
            frame.next()
            assertEquals(1, frame.field)
            frame.varint()
        }
        assertEquals(8, ids.toSet().size)
    }

    private fun link(chunkIds: () -> Long = { 1 }, clock: () -> Long = { 0 }): Pair<NoiseTransport, VmLink> {
        fun ciphers(send: String, receive: String) =
            NoiseCiphers(NoiseCipher(vectors.hex(send)), NoiseCipher(vectors.hex(receive)))
        return Pair(
            NoiseTransport(ciphers("gadget_key", "vm_key"), clock, chunkIds), VmLink(ciphers("vm_key", "gadget_key")),
        )
    }

    private fun assertDead(gadget: NoiseTransport) {
        for (action in listOf<() -> Any?>(
            { gadget.request(Service.DAEMON, "GET", "/") }, { gadget.bodyChunk(Service.DAEMON, 1, ByteArray(1)) },
            { gadget.reset(Service.DAEMON, 1) }, { gadget.receive(ByteArray(16)) },
        )) assertEquals("transport is dead after a failure", refusal(action))
    }

    private fun refusal(action: () -> Any?): String? = assertThrows(NoiseException::class.java) { action() }.message

    /** As tools/vectors.py describes a frame. */
    private fun described(frame: VmFrame?): Map<String, Any?>? = when (frame) {
        null -> null
        is VmFrame.Response -> mapOf(
            "kind" to "response", "stream" to frame.streamId, "status" to frame.status.toLong(),
            "headers" to frame.headers.map { listOf(it.key, it.value) }, "body" to shown(frame.body), "end" to frame.endBody,
        )
        is VmFrame.BodyChunk ->
            mapOf("kind" to "body_chunk", "stream" to frame.streamId, "body" to shown(frame.data), "end" to frame.endBody)
        is VmFrame.Reset ->
            mapOf(
                "kind" to "reset", "stream" to frame.streamId, "code" to frame.code.code.toLong(),
                "code_name" to frame.code.name, "reason" to frame.reason,
            )
    }

    private fun shown(data: ByteArray): Map<String, Any?> =
        if (data.size <= 2048) {
            mapOf("hex" to hex(data))
        } else {
            mapOf("size" to data.size.toLong(), "sha256" to hex(MessageDigest.getInstance("SHA-256").digest(data)))
        }

    private fun assertShown(expected: Map<String, Any?>, data: ByteArray) = assertEquals(expected, shown(data))

    private fun pattern(size: Long) = ByteArray(size.toInt()) { (it * 7 + (it shr 8)).toByte() }

    private fun Map<String, Any?>.long(key: String): Long = getValue(key) as Long

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.any(key: String) = getValue(key) as Map<String, Any?>

    private fun Map<String, Any?>.body(): ByteArray =
        any("body").let { if ("size" in it) pattern(it.long("size")) else it.hex("hex") }

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.headers(): List<Header> =
        (getValue("headers") as List<List<String>>).map { (key, value) -> Header(key, value) }
}
