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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** RFC 5869, appendix A, the SHA-256 cases. */
class HkdfTest {
    @Test
    fun `case 1, basic`() = check(
        secret = "0b".repeat(22), salt = "000102030405060708090a0b0c", info = "f0f1f2f3f4f5f6f7f8f9", length = 42,
        key = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        out = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    )

    @Test
    fun `case 2, longer than two blocks`() = check(
        secret = range(0x00, 0x4f), salt = range(0x60, 0xaf), info = range(0xb0, 0xff), length = 82,
        key = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        out = "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09" +
            "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
    )

    @Test
    fun `case 3, no salt and no info`() = check(
        secret = "0b".repeat(22), salt = "", info = "", length = 42,
        key = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        out = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    )

    @Test
    fun `refuses a length it cannot make`() {
        assertEquals(255 * 32, Hkdf.expand(ByteArray(32), ByteArray(0), 255 * 32).size)
        for (length in listOf(0, 255 * 32 + 1)) {
            assertThrows(IllegalArgumentException::class.java) { Hkdf.expand(ByteArray(32), ByteArray(0), length) }
        }
    }

    private fun range(from: Int, to: Int) = (from..to).joinToString("") { "%02x".format(it) }

    private fun check(secret: String, salt: String, info: String, length: Int, key: String, out: String) {
        val extracted = Hkdf.extract(unhex(salt), unhex(secret))
        assertEquals(key, hex(extracted))
        assertEquals(out, hex(Hkdf.expand(extracted, unhex(info), length)))
    }
}
