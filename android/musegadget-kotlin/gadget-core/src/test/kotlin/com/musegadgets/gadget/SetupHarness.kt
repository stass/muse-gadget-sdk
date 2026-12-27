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
import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPrivateKeySpec
import javax.crypto.Cipher
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Delay
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.launch

/** What tools/vectors.py recorded, and the identities and keys it used. */
internal object SetupVectors {
    val file = Vectors.own("setup.json")
    val conversations = file.objects("conversations")
    val deviceNonce = file.party("device").hex("nonce")

    fun deviceKey() = keyPair("device")

    fun phone() = TestPhone(keyPair("phone"), file.party("phone").hex("nonce"))

    private fun keyPair(party: String): KeyPair {
        val key = file.party(party)
        val scalar = BigInteger(key.text("key"), 16)
        return KeyPair(
            P256.decodePoint(Base64Url.decode(key["pub"])),
            KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(scalar, P256.parameters)),
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.party(name: String) = getValue(name) as Map<String, Any?>
}

/** The phone's side, in Kotlin. Row 3 of the tests holds its bytes to those of the Python phone. */
internal class TestPhone(private val key: KeyPair, private val nonce: ByteArray) {
    private val pub = Base64Url.encode(P256.encodePoint(key.public as ECPublicKey))
    private var keys: Pairing.Keys? = null
    private var sent = 0L

    fun hello(vararg changes: Pair<String, Any?>): String = Json.write(
        linkedMapOf(
            "action" to "pairing_client_hello", "version" to 5, "pairing_auth" to "none",
            "pairing_policy" to "confirm_app", "mobile_pub" to pub, "mobile_nonce" to Base64Url.encode(nonce),
        ) + changes,
    )

    fun ready(message: Map<String, Any?>) {
        val secret = P256.agree(key.private, P256.decodePoint(Base64Url.decode(message["device_pub"])))
        keys = Pairing.deriveKeys(
            secret, nonce, Base64Url.decode(message["device_nonce"]), Base64Url.decode(message["transcript_hash"]),
        )
        sent = 0
    }

    fun seal(text: String): Map<String, Any?> {
        val counter = sent++
        val sealed = crypt(Cipher.ENCRYPT_MODE, Pairing.Direction.TO_DEVICE, counter, text.toByteArray())
        return linkedMapOf(
            "action" to "pairing_encrypted", "session_id" to Base64Url.encode(keys!!.sessionId),
            "counter" to "$counter",
            "ciphertext" to Base64Url.encode(sealed.copyOf(sealed.size - 16)),
            "tag" to Base64Url.encode(sealed.copyOfRange(sealed.size - 16, sealed.size)),
        )
    }

    fun open(envelope: Map<String, Any?>): String = String(
        crypt(
            Cipher.DECRYPT_MODE, Pairing.Direction.FROM_DEVICE, envelope.text("counter").toLong(),
            Base64Url.decode(envelope["ciphertext"]) + Base64Url.decode(envelope["tag"]),
        ),
    )

    private fun crypt(mode: Int, direction: Pairing.Direction, counter: Long, data: ByteArray): ByteArray {
        val keys = keys!!
        val key = if (direction == Pairing.Direction.TO_DEVICE) keys.mobileTx else keys.mobileRx
        return Pairing.crypt(mode, key, direction, counter, Base64Url.encode(keys.sessionId), data)
    }
}

/** Runs tasks and ends timeouts only when told to, all on the calling thread, so that tests need no waiting. */
@OptIn(InternalCoroutinesApi::class)
internal class QueueDispatcher : CoroutineDispatcher(), Delay {
    private val tasks = ArrayDeque<Runnable>()
    private val timeouts = mutableListOf<Runnable>()

    /** Whether the code asking runs in one of this dispatcher's tasks. */
    var running = false
        private set

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        tasks.addLast(block)
    }

    override fun invokeOnTimeout(timeMillis: Long, block: Runnable, context: CoroutineContext): DisposableHandle {
        timeouts += block
        return DisposableHandle { timeouts -= block }
    }

    override fun scheduleResumeAfterDelay(timeMillis: Long, continuation: CancellableContinuation<Unit>) =
        throw UnsupportedOperationException()

    fun endTimeouts() = timeouts.toList().forEach(Runnable::run)

    /** Returns whether there was anything to run. */
    fun runAll(): Boolean {
        val outer = running
        running = true
        try {
            var any = false
            while (true) {
                (tasks.removeFirstOrNull() ?: return any).run()
                any = true
            }
        } finally {
            running = outer
        }
    }
}

/** A controller, its phone, and fakes of all it is given. */
internal class SetupHarness(
    override var mtu: Int = 185,
    sdkToken: String? = null,
    deviceNonce: ByteArray = SetupVectors.deviceNonce,
    var reachesVm: suspend () -> Boolean = { true },
    var save: (SetupCredentials) -> Boolean = { true },
    var onComplete: () -> Unit = {},
) : SetupTransport, CredentialsSink {
    var now = 1_000_000L
    var online = true
    val packets = mutableListOf<ByteArray>()
    val disconnects = mutableListOf<Long>()
    val saved = mutableListOf<SetupCredentials>()
    val logged = mutableListOf<String>()
    val failures = mutableListOf<PairingFailure?>()
    var completed = 0

    /** Runs before packets are taken, and may suspend, as a transport does that is full. */
    var beforeSend: suspend () -> Unit = {}
    val phone = SetupVectors.phone()
    val dispatcher = QueueDispatcher()
    val io = QueueDispatcher()

    private val file = SetupVectors.file
    val pairing = PairingSession(
        nodeId = file.text("node_id"), deviceId = file.text("device_id"), mac = file.text("mac"),
        firmwareVersion = file.text("version"), sdkToken = sdkToken, clockMillis = { now },
        generateKey = SetupVectors::deviceKey, randomBytes = { deviceNonce },
    )
    val controller = SetupController(
        pairing = pairing, nodeId = file.text("node_id"), version = file.text("version"), transport = this,
        network = { online }, sink = this, owner = dispatcher, io = io, log = { logged += it },
        onFailure = { failures += it }, onComplete = { completed++; onComplete() },
    )
    val job = CoroutineScope(dispatcher).launch { controller.run() }

    override suspend fun sendPackets(packets: List<ByteArray>) {
        beforeSend()
        this.packets += packets
    }

    override fun disconnect(delayMillis: Long) {
        disconnects += delayMillis
    }

    override suspend fun check(credentials: SetupCredentials) = PairingFailure.AccessRefused.takeUnless { reachesVm() }

    override fun save(credentials: SetupCredentials): Boolean = save.invoke(credentials).also { if (it) saved += credentials }

    /** Delivers a message and returns what came back, opened: JSON or a plaintext status. */
    fun say(text: String, sealed: Boolean = false): List<String> =
        deliver(BleFraming.encode((if (sealed) Json.write(phone.seal(text)) else text).toByteArray(), mtu))

    fun deliver(packets: List<ByteArray>): List<String> {
        packets.forEach(controller::onWrite)
        return answers()
    }

    /** Runs the device; returns what it sends, which with its disconnects replaces what was kept before. */
    fun answers(): List<String> {
        packets.clear()
        disconnects.clear()
        @Suppress("ControlFlowWithEmptyBody")
        while (dispatcher.runAll() or io.runAll()) {}
        val assembler = ChunkAssembler()
        return packets.mapNotNull(assembler::feed).map { String(it) }.map { text ->
            if (!text.startsWith("{")) return@map text
            val message = Json.parseObject(text)
            if (message["type"] == "pairing_ready") phone.ready(message)
            if (message["type"] == "pairing_encrypted") phone.open(message) else text
        }
    }

    fun pair(): SetupHarness = apply {
        say(phone.hello())
        say("""{"action":"pairing_client_finished"}""", sealed = true)
        check(pairing.confirmed)
    }
}

internal fun status(name: String) = """{"type":"status","status":"$name"}"""

internal fun provision(vararg changes: Pair<String, Any?>): String = Json.write(
    linkedMapOf<String, Any?>(
        "action" to "provision_v2", "ssid" to "HomeNet", "password" to "wifi-secret", "access_token" to "device-access",
        "refresh_token" to "device-refresh", "token_type" to "device",
    ) + changes,
)
