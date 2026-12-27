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
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal fun sha256(vararg parts: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").run {
        parts.forEach(::update)
        digest()
    }

/** HKDF with SHA-256 (RFC 5869). */
internal object Hkdf {
    const val HASH_BYTES = 32

    fun extract(salt: ByteArray, secret: ByteArray): ByteArray =
        // A key may not be empty in the JCA. RFC 5869 defines no salt as a hash length of zeros.
        hmac(if (salt.isEmpty()) ByteArray(HASH_BYTES) else salt).doFinal(secret)

    fun expand(key: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * HASH_BYTES) { "invalid length" }
        val mac = hmac(key)
        val out = ByteArray(length)
        var block = ByteArray(0)
        var done = 0
        var counter = 1
        while (done < length) {
            mac.update(block)
            mac.update(info)
            block = mac.doFinal(byteArrayOf(counter++.toByte()))
            val take = minOf(block.size, length - done)
            block.copyInto(out, done, 0, take)
            done += take
        }
        return out
    }

    private fun hmac(key: ByteArray): Mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
}
