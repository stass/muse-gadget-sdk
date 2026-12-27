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
import org.bouncycastle.math.ec.rfc7748.X25519 as Rfc7748

/**
 * X25519 (RFC 7748), with keys as 32 bytes. BouncyCastle's class is called directly and no JCA provider is registered:
 * Android before API 31 has no X25519 of its own, and has its own provider under BouncyCastle's name.
 */
internal object X25519 {
    const val KEY_BYTES = 32

    private val lowOrderPoints = listOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ).map { point -> ByteArray(KEY_BYTES) { point.substring(2 * it, 2 * it + 2).toInt(16).toByte() } }

    fun generatePrivateKey(): ByteArray = ByteArray(KEY_BYTES).also(SecureRandom()::nextBytes)

    fun publicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_BYTES) { "invalid private key length" }
        return ByteArray(KEY_BYTES).also { Rfc7748.scalarMultBase(privateKey, 0, it, 0) }
    }

    /** Throws [NoiseException] for a public key that would make the shared secret known to everyone. */
    fun agree(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_BYTES) { "invalid private key length" }
        if (publicKey.size != KEY_BYTES) throw NoiseException("invalid public key length")
        if (lowOrderPoints.any(publicKey::contentEquals)) throw NoiseException("low-order public key")
        val shared = ByteArray(KEY_BYTES)
        // False for an all-zero result: the points above have other encodings, with the unused top bit set.
        if (!Rfc7748.calculateAgreement(privateKey, 0, publicKey, 0, shared, 0)) {
            throw NoiseException("all-zero shared secret")
        }
        return shared
    }
}
