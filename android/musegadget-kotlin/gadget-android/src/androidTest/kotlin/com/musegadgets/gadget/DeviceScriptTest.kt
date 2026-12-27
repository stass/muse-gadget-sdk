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

import android.os.Build
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import java.io.IOException
import java.security.KeyStore
import java.security.cert.X509Certificate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Test

/** The parts of tools/device_test.py, which does something to the device between them. Skipped without it. */
class DeviceScriptTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val record = "synthetic-a0".toByteArray()

    private fun part(name: String) = assumeTrue(InstrumentationRegistry.getArguments().getString("part") == name)

    private fun <T> store(use: (SealedStore) -> T): T = SealedStore.open(context).use(use)

    @Test
    fun seal() {
        part("seal")
        store { it.write(record) }
    }

    @Test
    fun opens() {
        part("opens")
        store { assertArrayEquals(record, it.read()) }
    }

    /** The file of another device is here, and no key. */
    @Test
    fun foreign() {
        part("foreign")
        store {
            assertNull(it.read())
            it.write("synthetic-a1".toByteArray())
        }
        store { assertArrayEquals("synthetic-a1".toByteArray(), it.read()) }
    }

    /** The files are on a disk of 64 KiB. */
    @Test
    fun fullDisk() {
        part("fullDisk")
        store {
            it.write(record)
            assertThrows(IOException::class.java) { it.write(ByteArray(300_000)) }
            assertArrayEquals(record, it.read())
        }
        store {
            assertArrayEquals(record, it.read())
            it.write("synthetic-a1".toByteArray())
            assertArrayEquals("synthetic-a1".toByteArray(), it.read())
        }
    }

    /** The Keystore service is stopped. */
    @Test
    fun unavailable() {
        part("unavailable")
        val expected = if (Build.VERSION.SDK_INT < 31) NullPointerException::class else IllegalStateException::class
        store {
            for (use in listOf({ it.read() }, { it.write(record) })) {
                assertEquals(expected, assertThrows(Exception::class.java) { use() }::class)
            }
        }
    }

    /** One root was added as a user's. */
    @Test
    fun userRoot() {
        part("userRoot")
        val android = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val added = android.aliases().toList().filter { it.startsWith("user:") }
            .map { android.getCertificate(it) as X509Certificate }
        assertEquals(1, added.size)
        val roots = SystemTrust.platformRoots()
        assertFalse(added.single() in roots)
        assertFalse(added.single() in SystemTrust.client().x509TrustManager!!.acceptedIssuers)
        Log.i("DeviceScriptTest", "${roots.size} system roots, ${roots.count(SystemTrust::isCompromised)} compromised")
    }
}
