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

import java.util.Base64

/** Unpadded base64url, accepting what the firmware accepts. */
internal object Base64Url {
    const val MAX_CHARS = 4096

    fun encode(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    /** Throws [IllegalArgumentException] for a value that is not a string, is empty or too long, or is not base64url. */
    fun decode(text: Any?, maxChars: Int = MAX_CHARS): ByteArray {
        require(text is String && text.length in 1..maxChars) { "invalid base64url length" }
        require(text.length % 4 != 1 && text.all(::isDigit)) { "invalid base64url" }
        return Base64.getUrlDecoder().decode(text)
    }

    private fun isDigit(c: Char) = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'
}
