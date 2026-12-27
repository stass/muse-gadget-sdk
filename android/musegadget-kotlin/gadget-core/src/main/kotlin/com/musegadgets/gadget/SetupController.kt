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

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** The way to the phone. Called only on the controller's owner dispatcher, so it must not block. */
internal interface SetupTransport {
    /** The connection's ATT MTU now. */
    val mtu: Int

    /**
     * Sends one notification for each packet, in order. Suspends until the transport can take more, and so sets the
     * pace: the controller reads no further message meanwhile, and nothing else bounds what a phone can ask for. The
     * transport must therefore hold only a few packets, not queue them all and return. Calls never overlap.
     *
     * Must be cancellable while it waits. It is cancelled when the phone leaves or setup ends, perhaps in the middle of
     * a message; packets not yet sent are then dropped. Throws if the connection is gone.
     */
    suspend fun sendPackets(packets: List<ByteArray>)

    /**
     * Closes the connection after [delayMillis], which lets what is queued go out first. Must work while [sendPackets]
     * waits. [SetupController.onDisconnect] is called once it is closed, as for any other disconnect.
     */
    fun disconnect(delayMillis: Long)
}

internal fun interface SetupNetwork {
    /** The last known state, at once: the app waits only about 3 s for `get_device_info`. */
    fun isOnline(): Boolean
}

/** How far a phone has come, in this order. */
internal enum class SetupProgress {
    NONE,

    /** It sent a valid hello. */
    SESSION,

    /** It has proved that it has the session's keys, and has been told so. */
    CONFIRMED,

    /** It gave the gadget its tokens, which are being tried. */
    CHECKING,
    SAVED,
}

/** What `provision_v2` gives the device. Not a data class: its text must never show a token. */
internal class SetupCredentials(
    val accessToken: String,
    val refreshToken: String,
    val username: String,
    val apiUrl: String,
    val apiUrlV2: String,
    val noiseHost: String,
    /** The VM the app was connected to during setup, if it named one. A hint. */
    val preferredVmId: String?,
)

/** Takes the credentials of a pairing. An exception from [check] counts as [PairingFailure.MuseUnreachable]. */
internal interface CredentialsSink {
    /**
     * Null if the Muse API lists a VM for the device token, and otherwise why the gadget cannot be paired. Runs on the io
     * dispatcher. Cancelled when the phone leaves; if it goes on regardless, its answer is ignored, and it may overlap
     * with the check for the next phone.
     */
    suspend fun check(credentials: SetupCredentials): PairingFailure?

    /**
     * Stores the pairing; false if it could not, which an exception says too, or if the stored pairing changed since
     * setup opened. Runs on the io dispatcher. Disconnects and messages wait until it returns, so it must be quick: local
     * storage only.
     */
    fun save(credentials: SetupCredentials): Boolean
}

/**
 * The setup commands behind the GATT service, for one phone at a time.
 *
 * All state belongs to [owner], which must run one task at a time and is never blocked. [onWrite] and [onDisconnect] may
 * be called from any thread and are handled in that order by [run], except that writes still waiting when the phone
 * leaves are dropped. [onFailure] is told, on any thread, why a phone did not get through, and null when one tries again.
 * It is told before the phone is, and before [onDisconnect] returns, and nothing more once a pairing is saved. [log] gets actions and statuses, never contents.
 */
internal class SetupController(
    private val pairing: PairingSession,
    private val nodeId: String,
    private val version: String,
    private val transport: SetupTransport,
    private val network: SetupNetwork,
    private val sink: CredentialsSink,
    private val owner: CoroutineDispatcher,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String) -> Unit = {},
    private val onFailure: (PairingFailure?) -> Unit = {},
    private val onComplete: () -> Unit = {},
) {
    /** What reaches the controller from other threads, for one connection. */
    private class Connection {
        val writes = Channel<ByteArray>(MAX_WAITING_WRITES)

        /** Completes when a write found no room. */
        val overflow = Job()

        /** Cancelled as soon as the phone leaves, before the owner has heard of it. */
        val link = Job()

        val progress = MutableStateFlow(SetupProgress.NONE)

        /** What went wrong last, unless the phone has tried again since. Guarded by this object's monitor. */
        var failure: PairingFailure? = null
    }

    /** Only the newest counts, so any number of disconnects takes no room and the last is never lost. */
    private val connections = MutableStateFlow(Connection())

    // Below: only on the owner.

    private var connection = connections.value
    private val assembler = ChunkAssembler()
    private var plaintextBlocked = false
    private var provisioning = false

    /**
     * Held while a message is handled and answered, and from the check that a session still stands until its credentials
     * are saved and that is reported. So answers leave whole and in the order they were sealed, and no message can
     * replace a session that is being saved.
     */
    private val turn = Mutex()

    /** Of the phone that is there now, and never of a later one. It does not go back if the phone starts again. */
    val progress: StateFlow<SetupProgress> get() = connections.value.progress

    private fun reached(progress: SetupProgress) = connection.progress.update { maxOf(it, progress) }

    fun onWrite(packet: ByteArray) {
        val connection = connections.value
        if (connection.writes.trySend(packet).isFailure) connection.overflow.complete()
    }

    /** Call it before the disconnect that follows. */
    fun onTimeout() = unfinished(connections.value, PairingFailure.TimedOut)

    fun onDisconnect() {
        val left = connections.getAndUpdate { Connection() }
        unfinished(left, PairingFailure.PhoneLeft)
        left.link.cancel()
        left.writes.cancel()
    }

    /**
     * The credentials are saved. From then on there is no failure to tell, of this phone or a later one. Set on the owner,
     * under the monitor of the connection that paired.
     */
    @Volatile
    private var paired = false

    /** The phone got no further, because of [cause] if nothing better is known. */
    private fun unfinished(connection: Connection, cause: PairingFailure) = synchronized(connection) {
        val progress = connection.progress.value
        if (connection.failure != null || progress == SetupProgress.NONE) return
        tell(connection, if (progress == SetupProgress.SESSION) PairingFailure.NotConfirmed else cause)
    }

    private fun tell(connection: Connection, failure: PairingFailure?) = synchronized(connection) {
        if (paired) return
        connection.failure = failure
        onFailure(failure)
    }

    /** Nothing if the phone has begun anew since: this is not about its newer session. */
    private fun tellOf(generation: Long, failure: PairingFailure) {
        if (pairing.isCurrent(generation)) tell(connection, failure)
    }

    /** Serves the phone until cancelled. A save under way then still ends, and is reported, before this returns. */
    suspend fun run(): Unit = withContext(owner) {
        // This ends the work for one connection before that for the next begins, and so waits for a save under way.
        connections.collectLatest { serve(it, checks = this) }
    }

    private suspend fun serve(next: Connection, checks: CoroutineScope): Unit = coroutineScope {
        if (next !== connection) log("phone disconnected")
        connection = next
        assembler.reset()
        plaintextBlocked = false
        provisioning = false
        pairing.reset()
        val messages = launch {
            for (packet in next.writes) {
                ensureActive()
                if (!next.link.isActive) break
                guarded("setup command") {
                    assembler.feed(packet)?.let { turn.withLock { handleMessage(it, decrypted = false, checks) } }
                }
            }
        }
        next.overflow.join()
        messages.cancel()
        if (next.link.isActive) {
            log("too many writes waiting")
            transport.disconnect(0)
        }
    }

    private suspend fun CoroutineScope.handleMessage(raw: ByteArray, decrypted: Boolean, checks: CoroutineScope) {
        val command = try {
            Json.parseObject(Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString())
        } catch (_: CharacterCodingException) {
            null
        } catch (_: JsonException) {
            null
        }
        if (command == null) {
            log("RX invalid JSON (${raw.size} bytes)")
            return sendStatus("error_invalid_command")
        }
        val action = command.string("action")
        // Other text is the phone's own, and could hold anything.
        log("RX ${if (action in KNOWN_ACTIONS) action else "unknown action"}${if (decrypted) " (encrypted)" else ""}")
        val sensitive = action in SENSITIVE_ACTIONS
        when {
            !decrypted && action == "pairing_client_hello" -> handleHello(command)
            !decrypted && action == "pairing_encrypted" -> handleRecord(command, checks)
            // Public, and apps read it again when they restart a handshake on the same connection.
            action == "get_device_info" -> sendJson(deviceInfo())
            !decrypted && plaintextBlocked -> log("plaintext ignored after pairing started")
            !decrypted && sensitive -> sendStatus("error_encryption_required")
            decrypted && action == "pairing_client_finished" -> handleClientFinished(command)
            decrypted && sensitive && !pairing.confirmed -> sendStatus("error_pairing_confirm_required")
            decrypted && action == "wifi_scan" -> handleWifiScan()
            decrypted && action == "provision_v2" -> handleProvision(command, checks)
            else -> sendStatus("error_unknown_action")
        }
    }

    private fun deviceInfo(): Map<String, Any?> =
        linkedMapOf<String, Any?>("type" to "device_info", "node_id" to nodeId, "version" to version) +
            pairing.deviceInfo() + linkedMapOf("build_sha" to "", "network_ready" to network.isOnline())

    private suspend fun handleHello(command: Map<String, Any?>) {
        val ready = try {
            pairing.handleHello(command)
        } catch (error: PairingException) {
            tell(connection, PairingFailure.NotUnderstood)
            return sendStatus(error.status)
        }
        plaintextBlocked = true
        tell(connection, null)
        reached(SetupProgress.SESSION)
        sendJson(ready)
    }

    private suspend fun CoroutineScope.handleRecord(envelope: Map<String, Any?>, checks: CoroutineScope) {
        val expired = pairing.state == PairingState.IDLE
        val plaintext = try {
            pairing.decrypt(envelope)
        } catch (error: PairingException) {
            if (expired) unfinished(connection, PairingFailure.TimedOut) else tell(connection, PairingFailure.NotUnderstood)
            sendStatus(error.status)
            return transport.disconnect(DISCONNECT_AFTER_ERROR_MS)
        }
        handleMessage(plaintext.toByteArray(), decrypted = true, checks)
    }

    private suspend fun handleClientFinished(command: Map<String, Any?>) {
        val generation = pairing.handleClientFinished(command)
        if (generation == 0L) {
            tell(connection, PairingFailure.NotUnderstood)
            sendStatus(Pairing.ERROR_DECRYPT)
            return transport.disconnect(DISCONNECT_AFTER_ERROR_MS)
        }
        sendStatus("pairing_confirmed", generation)
        reached(SetupProgress.CONFIRMED)
    }

    private suspend fun handleWifiScan() {
        val networks = if (network.isOnline()) listOf(CURRENT_CONNECTION) else emptyList()
        val scan = linkedMapOf("type" to "wifi_scan_result", "networks" to networks)
        val envelope = pairing.encryptJson(Json.write(scan)) ?: return log("TX wifi_scan_result suppressed")
        sendJson(envelope)
    }

    private suspend fun CoroutineScope.handleProvision(command: Map<String, Any?>, checks: CoroutineScope) {
        val credentials = SetupCredentials(
            accessToken = command.string("access_token"),
            refreshToken = command.string("refresh_token"),
            username = command.string("username"),
            apiUrl = command.string("api_url"),
            apiUrlV2 = command.string("api_url_v2"),
            noiseHost = command.string("noise_host"),
            preferredVmId = preferredVm(command["preferred_vm_id"]),
        )
        // The Wi-Fi fields must be there and go no further: the device sets up only when it is already online.
        if (command["ssid"] !is String || command["password"] !is String || credentials.accessToken.isEmpty() ||
            credentials.refreshToken.isEmpty() || command["token_type"] != "device"
        ) {
            tell(connection, PairingFailure.NotUnderstood)
            return sendStatus("error_missing_credentials")
        }
        if (!ServerHosts.apiAllowed(credentials.apiUrl) || !ServerHosts.apiAllowed(credentials.apiUrlV2) ||
            !ServerHosts.noiseAllowed(credentials.noiseHost)
        ) {
            tell(connection, PairingFailure.NotUnderstood)
            return sendStatus("error_invalid_host")
        }
        if (provisioning) return sendStatus("error_operation_in_progress")
        val generation = pairing.markProvisioning()
        if (generation == 0L) return sendStatus("error_pairing_confirm_required")

        sendStatus("wifi_connecting", generation)
        if (!network.isOnline()) {
            // The session stays in provisioning, so that the app can try again.
            pairing.extendProvisioning(generation)
            tell(connection, PairingFailure.NoNetwork)
            return sendStatus("wifi_failed", generation)
        }
        tell(connection, null)
        sendStatus("wifi_connected", generation)
        provisioning = true
        launch {
            try {
                guarded("provisioning") { provision(credentials, generation, checks) }
            } finally {
                provisioning = false
            }
        }
    }

    private suspend fun provision(credentials: SetupCredentials, generation: Long, checks: CoroutineScope) {
        reached(SetupProgress.CHECKING)
        // Not a child of this connection's work, so that a check that ignores cancellation cannot hold up the next one.
        val check = checks.async(io) { runCatching { sink.check(credentials) } }
        var problem: PairingFailure? = PairingFailure.MuseUnreachable
        try {
            guarded("token check") { problem = check.await().getOrThrow() }
        } finally {
            check.cancel()
        }
        turn.withLock {
            if (!connection.link.isActive) return
            problem?.let {
                tellOf(generation, it)
                return fail("auth_failed", generation)
            }
            // Once saved, the phone must hear of it, or it would show a failure for a gadget that is paired.
            withContext(NonCancellable) {
                val expired = !pairing.isProvisioning(generation)
                val saved = !expired && succeeds("save") { withContext(io) { sink.save(credentials) } }
                if (!saved) {
                    tellOf(generation, if (expired) PairingFailure.TimedOut else PairingFailure.NotSaved)
                    return@withContext report { fail("error_storage", generation) }
                }
                // The phone may have left during the save, which is no failure now.
                synchronized(connection) {
                    tell(connection, null)
                    paired = true
                }
                report { sendStatus("auth_ok", generation) }
                reached(SetupProgress.SAVED)
                onComplete()
            }
        }
    }

    /** Runs [send] even if [run] was cancelled, but not once the phone has left, and not for long. */
    private suspend fun report(send: suspend () -> Unit) = guarded("report of the save") {
        withContext(connection.link) { withTimeout(REPORT_TIMEOUT_MS) { send() } }
    }

    private suspend fun fail(status: String, generation: Long) {
        try {
            sendStatus(status, generation)
        } finally {
            // By now the session may belong to a newer attempt, or the connection to another phone.
            if (pairing.isCurrent(generation) && connection.link.isActive) {
                transport.disconnect(DISCONNECT_AFTER_PROVISION_MS)
            }
        }
    }

    /** Sends [status] sealed if there is a session, and otherwise in plaintext where the phone expects that. */
    private suspend fun sendStatus(status: String, generation: Long = 0) {
        val envelope = pairing.encryptStatus(status, generation)
        if (envelope != null) {
            sendJson(envelope)
        } else if (generation != 0L || plaintextBlocked || status !in PLAINTEXT_STATUSES) {
            return log("TX status suppressed: $status")
        } else {
            transport.sendPackets(listOf(status.toByteArray()))
        }
        log("TX status: $status")
    }

    private suspend fun sendJson(message: Map<String, Any?>) =
        transport.sendPackets(BleFraming.encode(Json.write(message).toByteArray(), transport.mtu))

    private suspend inline fun succeeds(what: String, block: () -> Boolean): Boolean {
        var result = false
        guarded(what) { result = block() }
        return result
    }

    /** Logs a failure by its class alone: an exception's message may quote what it failed on. */
    private suspend inline fun guarded(what: String, block: () -> Unit) {
        try {
            block()
        } catch (error: Exception) {
            // Lets the end of run() through, but not a timeout inside the block, which is also a CancellationException.
            currentCoroutineContext().ensureActive()
            log("$what failed: ${error.javaClass.simpleName}")
        }
    }

    private companion object {
        const val DISCONNECT_AFTER_ERROR_MS = 300L
        const val DISCONNECT_AFTER_PROVISION_MS = 500L
        const val REPORT_TIMEOUT_MS = 3_000L
        const val MAX_VM_ID_CHARS = 64

        /** Two of the longest messages: a phone waits for most answers before it writes again. */
        const val MAX_WAITING_WRITES = 2 * BleFraming.MAX_CHUNKS

        val SENSITIVE_ACTIONS = setOf(
            "provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth",
        )
        val KNOWN_ACTIONS = SENSITIVE_ACTIONS +
            setOf("get_device_info", "pairing_client_hello", "pairing_encrypted", "pairing_client_finished")
        val PLAINTEXT_STATUSES =
            setOf("error_encryption_required", Pairing.ERROR_INVALID_HELLO, Pairing.ERROR_DECRYPT)

        /**
         * The one network offered while online, marked open so that the app asks for no password. Never the real SSID:
         * Android gives that only to apps with the location permission.
         */
        val CURRENT_CONNECTION = linkedMapOf("ssid" to "Use current connection", "rssi" to -40, "secure" to false)

        fun Map<String, Any?>.string(key: String): String = this[key] as? String ?: ""

        /** Only a hint, so what is not a VM id is dropped and does not fail the setup. */
        fun preferredVm(value: Any?): String? =
            (value as? String)?.takeIf { it.length in 1..MAX_VM_ID_CHARS && it.all { c -> c in '!'..'~' } }
    }
}
