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

/** The VM's side of Noise XX, without the initiator's state checks. [ephemeral] and [static] are private keys. */
internal class NoiseXxResponder(
    prologue: ByteArray = ByteArray(0),
    private val ephemeral: ByteArray = X25519.generatePrivateKey(),
    private val static: ByteArray = X25519.generatePrivateKey(),
) {
    private val symmetric = NoiseSymmetricState(prologue)
    private lateinit var remoteEphemeral: ByteArray

    val handshakeHash: ByteArray
        get() = symmetric.hash

    /** Returns the initiator's payload. */
    fun readMessage1(message: ByteArray): ByteArray {
        remoteEphemeral = message.copyOf(X25519.KEY_BYTES)
        symmetric.mixHash(remoteEphemeral)
        return symmetric.decryptAndHash(message.copyOfRange(X25519.KEY_BYTES, message.size))
    }

    fun writeMessage2(payload: ByteArray = ByteArray(0)): ByteArray {
        val public = X25519.publicKey(ephemeral)
        symmetric.mixHash(public)
        symmetric.mixKey(X25519.agree(ephemeral, remoteEphemeral))
        val sealedKey = symmetric.encryptAndHash(X25519.publicKey(static))
        symmetric.mixKey(X25519.agree(static, remoteEphemeral))
        return public + sealedKey + symmetric.encryptAndHash(payload)
    }

    /** Returns the initiator's payload. */
    fun readMessage3(message: ByteArray): ByteArray {
        if (message.size < Noise.SEALED_KEY_BYTES + Noise.TAG_BYTES) throw NoiseException("message 3 too short")
        val remoteStatic = symmetric.decryptAndHash(message.copyOf(Noise.SEALED_KEY_BYTES))
        symmetric.mixKey(X25519.agree(ephemeral, remoteStatic))
        return symmetric.decryptAndHash(message.copyOfRange(Noise.SEALED_KEY_BYTES, message.size))
    }

    fun split(): NoiseCiphers {
        val (receive, send) = symmetric.split()
        return NoiseCiphers(send, receive)
    }
}
