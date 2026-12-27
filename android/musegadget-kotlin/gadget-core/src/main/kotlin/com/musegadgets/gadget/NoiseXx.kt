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
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** A Noise handshake, cipher, frame or envelope was refused, failed, or was used out of order. */
internal class NoiseException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The constants of Noise_XX_25519_AESGCM_SHA256. */
internal object Noise {
    const val PROTOCOL_NAME = "Noise_XX_25519_AESGCM_SHA256"
    const val HASH_BYTES = 32
    const val TAG_BYTES = 16
    const val SEALED_KEY_BYTES = X25519.KEY_BYTES + TAG_BYTES
    const val MIN_MESSAGE_2_BYTES = X25519.KEY_BYTES + SEALED_KEY_BYTES + TAG_BYTES

    /** A cipher stops here, as the Linux client does: the largest integer a double counts to exactly. */
    const val NONCE_LIMIT = (1L shl 53) - 1
}

/**
 * One direction of AES-256-GCM, with a nonce that counts messages. There is no rekey. After any failure, or when the
 * nonces run out, it refuses everything. Safe for use from several threads.
 */
internal class NoiseCipher(key: ByteArray, private var nonce: Long = 0) {
    private val key: SecretKeySpec
    private val lock = Any()
    private var dead = false

    init {
        require(key.size == 32) { "invalid key length" }
        this.key = SecretKeySpec(key, "AES")
    }

    /** The result ends with the tag. */
    fun encrypt(plaintext: ByteArray, ad: ByteArray = ByteArray(0)): ByteArray = crypt(Cipher.ENCRYPT_MODE, plaintext, ad)

    fun decrypt(ciphertext: ByteArray, ad: ByteArray = ByteArray(0)): ByteArray = crypt(Cipher.DECRYPT_MODE, ciphertext, ad)

    private fun crypt(mode: Int, text: ByteArray, ad: ByteArray): ByteArray = synchronized(lock) {
        if (dead) throw NoiseException("cipher is dead after a failure")
        dead = true // Until this call has succeeded.
        if (nonce >= Noise.NONCE_LIMIT) throw NoiseException("nonces exhausted")
        // JDK 17 throws a ProviderException for these, which is no GeneralSecurityException.
        if (mode == Cipher.DECRYPT_MODE && text.size < Noise.TAG_BYTES) throw NoiseException("decrypt failed")
        val iv = ByteBuffer.allocate(12).putInt(0).putLong(nonce++).array()
        val result = try {
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(mode, key, GCMParameterSpec(Noise.TAG_BYTES * 8, iv))
                updateAAD(ad)
                doFinal(text)
            }
        } catch (error: GeneralSecurityException) {
            throw NoiseException(if (mode == Cipher.DECRYPT_MODE) "decrypt failed" else "encrypt failed", error)
        }
        dead = false
        result
    }
}

/** What [NoiseXxInitiator.split] gives: one cipher for each direction, seen from this side. */
internal class NoiseCiphers(val send: NoiseCipher, val receive: NoiseCipher)

/** The Noise specification's SymmetricState: the chaining key, the transcript hash and the handshake's cipher. */
internal class NoiseSymmetricState(prologue: ByteArray) {
    private var chainingKey = Noise.PROTOCOL_NAME.toByteArray().copyOf(Noise.HASH_BYTES)
    private var cipher: NoiseCipher? = null

    var hash: ByteArray = chainingKey
        private set

    init {
        mixHash(prologue)
    }

    fun mixHash(data: ByteArray) {
        hash = sha256(hash, data)
    }

    fun mixKey(secret: ByteArray) {
        val (next, key) = derive(secret)
        chainingKey = next
        cipher = NoiseCipher(key)
    }

    /** Before the first [mixKey] the text goes as it is. */
    fun encryptAndHash(plaintext: ByteArray): ByteArray =
        (cipher?.encrypt(plaintext, hash) ?: plaintext).also(::mixHash)

    fun decryptAndHash(ciphertext: ByteArray): ByteArray =
        (cipher?.decrypt(ciphertext, hash) ?: ciphertext).also { mixHash(ciphertext) }

    /** The initiator's sending cipher, then the responder's. */
    fun split(): Pair<NoiseCipher, NoiseCipher> {
        val (first, second) = derive(ByteArray(0))
        clear()
        return Pair(NoiseCipher(first), NoiseCipher(second))
    }

    fun clear() {
        chainingKey = ByteArray(Noise.HASH_BYTES)
        hash = ByteArray(Noise.HASH_BYTES)
        cipher = null
    }

    private fun derive(secret: ByteArray): Pair<ByteArray, ByteArray> {
        val out = Hkdf.expand(Hkdf.extract(chainingKey, secret), ByteArray(0), 2 * Noise.HASH_BYTES)
        return Pair(out.copyOf(Noise.HASH_BYTES), out.copyOfRange(Noise.HASH_BYTES, out.size))
    }
}

/**
 * The gadget's side of one Noise XX handshake; it sends first. Call [writeMessage1], [readMessage2], [writeMessage3] and
 * [split] once each, in that order. A step that fails ends the handshake, and it then yields no keys; a call out of order
 * is refused and changes nothing. Not safe for use from several threads.
 *
 * Both static keys are new for each session, so this hides the traffic but does not say who the peer is: the TLS
 * connection around it does that, and the bearer token in its upgrade request says who the gadget is. The gadget sends
 * no prologue and no payloads; those are for test vectors.
 *
 * [generatePrivateKey] gives the ephemeral key and then the static one.
 */
internal class NoiseXxInitiator(
    prologue: ByteArray = ByteArray(0),
    private val generatePrivateKey: () -> ByteArray = X25519::generatePrivateKey,
) {
    private enum class Phase { START, MESSAGE_1_SENT, MESSAGE_2_READ, MESSAGE_3_SENT, SPLIT, DEAD }

    private val symmetric = NoiseSymmetricState(prologue)
    private var phase = Phase.START
    private var ephemeral: ByteArray? = null
    private var remoteEphemeral: ByteArray? = null
    private var remoteStatic: ByteArray? = null

    /** The peer's static key, from [readMessage2] until [split]. */
    val remoteStaticKey: ByteArray?
        get() = remoteStatic?.copyOf()

    /** Names this session; both sides have the same one. Only between [writeMessage3] and [split]. */
    fun handshakeHash(): ByteArray {
        requirePhase(Phase.MESSAGE_3_SENT)
        return symmetric.hash.copyOf()
    }

    fun writeMessage1(payload: ByteArray = ByteArray(0)): ByteArray = step(Phase.START, Phase.MESSAGE_1_SENT) {
        val own = generatePrivateKey().also { ephemeral = it }
        val public = X25519.publicKey(own)
        symmetric.mixHash(public)
        public + symmetric.encryptAndHash(payload)
    }

    /** Returns the peer's payload. */
    fun readMessage2(message: ByteArray): ByteArray = step(Phase.MESSAGE_1_SENT, Phase.MESSAGE_2_READ) {
        if (message.size < Noise.MIN_MESSAGE_2_BYTES) throw NoiseException("message 2 too short")
        val own = checkNotNull(ephemeral)
        val staticEnd = X25519.KEY_BYTES + Noise.SEALED_KEY_BYTES
        val peer = message.copyOf(X25519.KEY_BYTES).also { remoteEphemeral = it }
        symmetric.mixHash(peer)
        symmetric.mixKey(X25519.agree(own, peer))
        val peerStatic = symmetric.decryptAndHash(message.copyOfRange(X25519.KEY_BYTES, staticEnd))
        symmetric.mixKey(X25519.agree(own, peerStatic))
        val payload = symmetric.decryptAndHash(message.copyOfRange(staticEnd, message.size))
        remoteStatic = peerStatic
        payload
    }

    fun writeMessage3(payload: ByteArray = ByteArray(0)): ByteArray = step(Phase.MESSAGE_2_READ, Phase.MESSAGE_3_SENT) {
        val own = generatePrivateKey()
        val sealedKey = symmetric.encryptAndHash(X25519.publicKey(own))
        symmetric.mixKey(X25519.agree(own, checkNotNull(remoteEphemeral)))
        sealedKey + symmetric.encryptAndHash(payload)
    }

    fun split(): NoiseCiphers = step(Phase.MESSAGE_3_SENT, Phase.SPLIT) {
        val (send, receive) = symmetric.split()
        forget()
        NoiseCiphers(send, receive)
    }

    /** Ends the handshake. Ciphers already given out keep working. */
    fun destroy() {
        phase = Phase.DEAD
        forget()
    }

    private inline fun <T> step(expected: Phase, next: Phase, action: () -> T): T {
        requirePhase(expected)
        phase = Phase.DEAD // Until the step has succeeded.
        try {
            return action().also { phase = next }
        } finally {
            if (phase == Phase.DEAD) forget()
        }
    }

    private fun requirePhase(expected: Phase) {
        if (phase == Phase.DEAD) throw NoiseException("handshake is dead")
        if (phase != expected) throw NoiseException("handshake step out of order")
    }

    private fun forget() {
        symmetric.clear()
        ephemeral = null
        remoteEphemeral = null
        remoteStatic = null
    }
}
