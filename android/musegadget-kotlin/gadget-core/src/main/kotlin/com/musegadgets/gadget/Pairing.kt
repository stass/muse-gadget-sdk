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
import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A handshake step failed; [status] is the error to report to the phone. */
internal class PairingException(val status: String) : Exception(status)

internal enum class PairingState { IDLE, WAIT_CLIENT_FINISHED, READY, PROVISIONING }

/** The constants, transcript and key schedule of pairing protocol version 5. */
internal object Pairing {
    const val VERSION = 5
    const val MODEL = "hatch_link"
    const val SUITE = "p256-hkdf-sha256-aes-gcm-v1"
    const val POLICY_BUTTON = "confirm_press"
    const val POLICY_APP = "confirm_app"
    const val AUTH_OFFICIAL = "fleet_ecdsa_p256_v1"
    const val AUTH_COMMUNITY = "none"
    const val BUTTON_CONFIRM_TIMEOUT_S = 60

    const val CLIENT_FINISHED_TIMEOUT_MS = 60_000L
    const val CONFIRMED_TIMEOUT_MS = 120_000L
    const val PROVISIONING_TIMEOUT_MS = 120_000L

    const val ERROR_INVALID_HELLO = "error_pairing_invalid_hello"
    const val ERROR_DECRYPT = "error_pairing_decrypt"

    const val NONCE_BYTES = 16
    const val TAG_BYTES = 16
    const val MAX_CIPHERTEXT_CHARS = 16384
    private const val SESSION_ID_BYTES = 16
    private const val RECORD_LABEL = "hatch-link ble setup v1"
    private const val SESSION_ID_LABEL = "hatch-link session id v1"

    enum class Direction(val code: Byte, val arrow: String) { TO_DEVICE(0, "m2d"), FROM_DEVICE(1, "d2m") }

    /** [mobileTx] opens the records the device receives and [mobileRx] seals the ones it sends. */
    class Keys(val mobileTx: ByteArray, val mobileRx: ByteArray, val sessionId: ByteArray)

    /** The canonical transcript; its SHA-256 is the `transcript_hash`. */
    fun transcript(
        community: Boolean,
        authEpoch: Long,
        policy: String,
        deviceId: String,
        nodeId: String,
        mac: String,
        firmwareVersion: String,
        mobilePub: String,
        devicePub: String,
        mobileNonce: String,
        deviceNonce: String,
    ): String {
        val button = policy == POLICY_BUTTON
        require(button || (community && policy == POLICY_APP)) { "unsupported pairing policy" }
        require(if (community) authEpoch == 0L else authEpoch > 0) { "invalid auth epoch" }
        val fields = listOf(deviceId, nodeId, mac, firmwareVersion, mobilePub, devicePub, mobileNonce, deviceNonce)
        require(fields.none(String::isEmpty)) { "transcript fields must be non-empty" }
        return listOf(
            "hatch-link-pairing-v$VERSION",
            "version=$VERSION",
            "initiator_role=mobile",
            "responder_role=link",
            "device_id=$deviceId",
            "node_id=$nodeId",
            "mac=$mac",
            "model=$MODEL",
            "firmware_version=$firmwareVersion",
            "selected_cipher_suite=$SUITE",
            "pairing_auth=${if (community) AUTH_COMMUNITY else AUTH_OFFICIAL}",
            "pairing_auth_epoch=$authEpoch",
            "pairing_policy=$policy",
            "confirm_timeout_seconds=${if (button) BUTTON_CONFIRM_TIMEOUT_S else 0}",
            "mobile_pub=$mobilePub",
            "device_pub=$devicePub",
            "mobile_nonce=$mobileNonce",
            "device_nonce=$deviceNonce",
        ).joinToString("\n")
    }

    fun deriveKeys(
        ecdhSecret: ByteArray,
        mobileNonce: ByteArray,
        deviceNonce: ByteArray,
        transcriptHash: ByteArray,
    ): Keys {
        val salt = sha256(mobileNonce, deviceNonce, transcriptHash)
        val sessionSecret = Hkdf.expand(Hkdf.extract(salt, ecdhSecret), RECORD_LABEL.toByteArray(), 32)
        return Keys(
            mobileTx = Hkdf.expand(sessionSecret, "mobile->device".toByteArray(), 32),
            mobileRx = Hkdf.expand(sessionSecret, "device->mobile".toByteArray(), 32),
            sessionId = sha256(SESSION_ID_LABEL.toByteArray(), transcriptHash, ecdhSecret).copyOf(SESSION_ID_BYTES),
        )
    }

    /** AES-256-GCM of one record. The result, like the [text] to open, ends with the tag. */
    fun crypt(
        mode: Int,
        key: ByteArray,
        direction: Direction,
        counter: Long,
        sessionId: String,
        text: ByteArray,
    ): ByteArray {
        val nonce = ByteBuffer.allocate(12).put(direction.code).put(ByteArray(3)).putLong(counter).array()
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
            updateAAD("$RECORD_LABEL|$sessionId|${direction.arrow}|$counter".toByteArray())
            doFinal(text)
        }
    }
}

/**
 * The device's side of one pairing, in community mode: no manufacturer proof, and the app's own confirmation in place of
 * a button. Safe for use from several threads.
 *
 * This hides the setup secrets from someone listening. It does not authenticate the phone, so it cannot stop an active
 * attacker in the middle.
 *
 * Steps that advance the handshake return a nonzero *generation*. Work done later for it (saving credentials, for one)
 * keeps that number and checks it first, so that an abandoned attempt cannot act on a newer one.
 *
 * [clockMillis] must not go backwards and must count time spent asleep: on Android, `SystemClock.elapsedRealtime`.
 */
internal class PairingSession(
    private val nodeId: String,
    private val deviceId: String,
    private val mac: String,
    firmwareVersion: String,
    private val sdkToken: String?,
    private val clockMillis: () -> Long,
    private val generateKey: () -> KeyPair = { P256.generate() },
    private val randomBytes: (Int) -> ByteArray = { size -> ByteArray(size).also(SecureRandom()::nextBytes) },
) {
    private class Session(val keys: Pairing.Keys, val id: String) {
        var received = 0L
        var sent = 0L
    }

    private val firmwareVersion = firmwareVersion.ifEmpty { "unknown" }
    private val lock = Any()
    private var generation = 1L
    private var current = PairingState.IDLE
    private var deadline = 0L

    /** Not null exactly when [current] is not IDLE. */
    private var session: Session? = null

    val state: PairingState
        get() = synchronized(lock) {
            live()
            current
        }

    val confirmed: Boolean
        get() = state.let { it == PairingState.READY || it == PairingState.PROVISIONING }

    /** The pairing fields of the `get_device_info` answer. */
    fun deviceInfo(): Map<String, Any?> = linkedMapOf(
        "device_id" to deviceId,
        "mac" to mac,
        "model" to Pairing.MODEL,
        "pairing_protocol" to Pairing.VERSION,
        "pairing_auth" to Pairing.AUTH_COMMUNITY,
        "pairing_auth_epoch" to 0,
        "pairing_policy" to Pairing.POLICY_APP,
    )

    fun isCurrent(generation: Long): Boolean = synchronized(lock) { generation != 0L && generation == this.generation }

    fun reset(): Unit = synchronized(lock) { restart() }

    /** Starts a session from `pairing_client_hello`; returns `pairing_ready`. */
    fun handleHello(message: Map<String, Any?>): Map<String, Any?> {
        val version = message["version"]
        if (version !is Number || version.toDouble() != Pairing.VERSION.toDouble() ||
            message["pairing_auth"] != Pairing.AUTH_COMMUNITY || message["pairing_policy"] != Pairing.POLICY_APP
        ) throw PairingException(Pairing.ERROR_INVALID_HELLO)

        synchronized(lock) {
            restart()
            val mobileNonce: ByteArray
            val mobileKey: ECPublicKey
            try {
                mobileKey = P256.decodePoint(Base64Url.decode(message["mobile_pub"]))
                mobileNonce = Base64Url.decode(message["mobile_nonce"])
                require(mobileNonce.size == Pairing.NONCE_BYTES) { "invalid nonce" }
            } catch (_: IllegalArgumentException) {
                throw PairingException(Pairing.ERROR_INVALID_HELLO)
            }
            val deviceKey = generateKey()
            val devicePub = Base64Url.encode(P256.encodePoint(deviceKey.public as ECPublicKey))
            val deviceNonce = randomBytes(Pairing.NONCE_BYTES)
            val transcript = Pairing.transcript(
                community = true,
                authEpoch = 0,
                policy = Pairing.POLICY_APP,
                deviceId = deviceId,
                nodeId = nodeId,
                mac = mac,
                firmwareVersion = firmwareVersion,
                // Encoded again: the phone's own text may differ in its unused bits.
                mobilePub = Base64Url.encode(P256.encodePoint(mobileKey)),
                devicePub = devicePub,
                mobileNonce = Base64Url.encode(mobileNonce),
                deviceNonce = Base64Url.encode(deviceNonce),
            )
            val transcriptHash = sha256(transcript.toByteArray())
            val secret = P256.agree(deviceKey.private, mobileKey)
            val keys = Pairing.deriveKeys(secret, mobileNonce, deviceNonce, transcriptHash)
            val sessionId = Base64Url.encode(keys.sessionId)
            session = Session(keys, sessionId)
            enter(PairingState.WAIT_CLIENT_FINISHED, Pairing.CLIENT_FINISHED_TIMEOUT_MS)
            return linkedMapOf(
                "type" to "pairing_ready",
                "version" to Pairing.VERSION,
                "device_id" to deviceId,
                "node_id" to nodeId,
                "mac" to mac,
                "model" to Pairing.MODEL,
                "firmware_version" to firmwareVersion,
                "pairing_auth" to Pairing.AUTH_COMMUNITY,
                "pairing_auth_epoch" to 0,
                "pairing_policy" to Pairing.POLICY_APP,
                "device_pub" to devicePub,
                "device_nonce" to Base64Url.encode(deviceNonce),
                "transcript_hash" to Base64Url.encode(transcriptHash),
                "session_id" to sessionId,
            )
        }
    }

    /**
     * Opens one `pairing_encrypted` record from the phone. Any failure (another session, a skipped or repeated counter,
     * a bad tag, the deadline) ends the session.
     */
    fun decrypt(envelope: Map<String, Any?>): String = synchronized(lock) {
        val session = live()
        try {
            requireNotNull(session) { "no session" }
            require(envelope["session_id"] == session.id) { "wrong session" }
            require(parseCounter(envelope["counter"]) == session.received) { "unexpected counter" }
            val ciphertext = Base64Url.decode(envelope["ciphertext"], Pairing.MAX_CIPHERTEXT_CHARS)
            val tag = Base64Url.decode(envelope["tag"])
            require(tag.size == Pairing.TAG_BYTES) { "invalid tag length" }
            val plaintext = Pairing.crypt(
                Cipher.DECRYPT_MODE, session.keys.mobileTx, Pairing.Direction.TO_DEVICE, session.received, session.id,
                ciphertext + tag,
            )
            // A new decoder refuses bad UTF-8, where String() would replace it.
            val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(plaintext)).toString()
            session.received++
            text
        } catch (error: Exception) {
            restart()
            when (error) {
                is IllegalArgumentException, is GeneralSecurityException, is CharacterCodingException ->
                    throw PairingException(Pairing.ERROR_DECRYPT)
                else -> throw error
            }
        }
    }

    /**
     * Confirms the session. [command] must be the first record and exactly `{"action":"pairing_client_finished"}`: the
     * app has already asked its user. Returns the new generation, or 0 after ending the session.
     */
    fun handleClientFinished(command: Map<String, Any?>): Long = synchronized(lock) {
        val session = live()
        if (session == null || current != PairingState.WAIT_CLIENT_FINISHED || session.received != 1L ||
            command != mapOf("action" to "pairing_client_finished")
        ) {
            restart()
            return 0
        }
        generation++
        enter(PairingState.READY, Pairing.CONFIRMED_TIMEOUT_MS)
        generation
    }

    /** Starts provisioning in a confirmed session, or finds it started; returns its generation, or 0. */
    fun markProvisioning(): Long = synchronized(lock) {
        if (live() != null && current == PairingState.READY) {
            generation++
            enter(PairingState.PROVISIONING, Pairing.PROVISIONING_TIMEOUT_MS)
        }
        if (current == PairingState.PROVISIONING) generation else 0
    }

    fun extendProvisioning(generation: Long): Boolean = synchronized(lock) {
        isProvisioning(generation).also {
            if (it) enter(PairingState.PROVISIONING, Pairing.PROVISIONING_TIMEOUT_MS)
        }
    }

    /** Whether the provisioning session of [generation] still stands. */
    fun isProvisioning(generation: Long): Boolean = synchronized(lock) {
        generation != 0L && generation == this.generation && live() != null && current == PairingState.PROVISIONING
    }

    /** Seals one record for the phone; null when there is no session, or [generation] is given and is out of date. */
    fun encryptJson(plaintext: String, generation: Long = 0): Map<String, Any?>? = synchronized(lock) {
        if (generation != 0L && generation != this.generation) return null
        val session = live() ?: return null
        val counter = session.sent
        val sealed = Pairing.crypt(
            Cipher.ENCRYPT_MODE, session.keys.mobileRx, Pairing.Direction.FROM_DEVICE, counter, session.id,
            plaintext.encodeToByteArray(throwOnInvalidSequence = true),
        )
        session.sent++
        val end = sealed.size - Pairing.TAG_BYTES
        linkedMapOf(
            "type" to "pairing_encrypted",
            "session_id" to session.id,
            "counter" to counter.toString(),
            "ciphertext" to Base64Url.encode(sealed.copyOf(end)),
            "tag" to Base64Url.encode(sealed.copyOfRange(end, sealed.size)),
        )
    }

    fun encryptStatus(status: String, generation: Long = 0): Map<String, Any?>? {
        val message = linkedMapOf("type" to "status", "status" to status)
        // Apps read only type and status, so older ones ignore the token.
        if (!sdkToken.isNullOrEmpty() && status == "pairing_confirmed") message["sdk_token"] = sdkToken
        return encryptJson(Json.write(message), generation)
    }

    private fun enter(state: PairingState, timeoutMillis: Long) {
        current = state
        deadline = clockMillis() + timeoutMillis
    }

    private fun restart() {
        generation++
        clear()
    }

    private fun clear() {
        current = PairingState.IDLE
        session = null
    }

    /** The session, unless there is none or its time is up. */
    private fun live(): Session? {
        // An expired session keeps its generation, so that its owner can still recognise it and close the connection.
        if (session != null && clockMillis() > deadline) clear()
        return session
    }

    private fun parseCounter(text: Any?): Long {
        require(text is String && text.length in 1..Json.MAX_INTEGER_DIGITS && text.all { it in '0'..'9' }) { "invalid counter" }
        return requireNotNull(text.toLongOrNull()) { "counter overflow" }
    }
}
