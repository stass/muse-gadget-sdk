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
import java.security.MessageDigest

internal object SdkToken {
    /** As gadgets.muse.ai issues them: 43 characters of canonical base64url after the prefix. */
    private val FORMAT = Regex("mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

    fun isValid(token: String): Boolean = FORMAT.matches(token)

    /** [text] without the space around it, or `IllegalArgumentException`, whose message does not show it. */
    fun requireValid(text: String): String = text.trim().also {
        require(isValid(it)) { "not an SDK token; copy it again from gadgets.muse.ai" }
    }

    /** What may be shown and logged of a token, spelled as by the Linux client. */
    fun fingerprint(token: String): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
        return "${token.length} chars, sha256 ${lowerHex(hash).take(8)}"
    }

    /** The part gadgets.muse.ai shows. It tells which token a pairing was made with; never logged. */
    fun hint(token: String?): String = if (token.isNullOrEmpty()) "none" else token.take(12)
}

internal fun lowerHex(bytes: ByteArray): String =
    bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

/** Refuses bytes that are not UTF-8, where `String(bytes)` would replace them. */
internal fun decodeUtf8(bytes: ByteArray): String =
    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
