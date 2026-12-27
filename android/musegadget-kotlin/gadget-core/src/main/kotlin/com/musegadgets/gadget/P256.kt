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
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement

/** P-256 key agreement on the platform's own provider, with points as 65 uncompressed bytes. */
internal object P256 {
    const val POINT_BYTES = 65
    private const val FIELD_BYTES = 32

    val parameters: ECParameterSpec = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(ECParameterSpec::class.java)
    }

    fun generate(random: SecureRandom = SecureRandom()): KeyPair =
        KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"), random)
            generateKeyPair()
        }

    /** Throws [IllegalArgumentException] unless [data] is an uncompressed point on the curve. */
    fun decodePoint(data: ByteArray): ECPublicKey {
        require(data.size == POINT_BYTES && data[0] == 4.toByte()) { "not an uncompressed point" }
        val x = BigInteger(1, data.copyOfRange(1, 1 + FIELD_BYTES))
        val y = BigInteger(1, data.copyOfRange(1 + FIELD_BYTES, POINT_BYTES))
        // Checked here because not every provider does it, and a point off the curve can reveal the private key.
        val curve = parameters.curve
        val p = (curve.field as ECFieldFp).p
        require(x < p && y < p) { "not on the curve" }
        val right = x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(p)
        require(y.multiply(y).mod(p) == right) { "not on the curve" }
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), parameters)) as ECPublicKey
    }

    fun encodePoint(key: ECPublicKey): ByteArray =
        byteArrayOf(4) + fieldBytes(key.w.affineX) + fieldBytes(key.w.affineY)

    fun agree(own: PrivateKey, peer: ECPublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH").run {
            init(own)
            doPhase(peer, true)
            generateSecret()
        }

    private fun fieldBytes(value: BigInteger): ByteArray {
        val bytes = value.toByteArray() // Has a leading zero when the top bit is set, and drops others.
        val out = ByteArray(FIELD_BYTES)
        val size = minOf(bytes.size, FIELD_BYTES)
        bytes.copyInto(out, FIELD_BYTES - size, bytes.size - size)
        return out
    }
}
