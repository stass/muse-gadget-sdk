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

import java.io.BufferedReader
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The controller, on real threads, against tools/phone.py: a phone made from the Linux client's own pairing code. */
class PythonPhoneTest {
    @Before
    fun `Python has what the phone needs`() = PythonTool.requirePackages("cryptography")

    @Test
    fun `a Python phone sets the gadget up`() {
        for (mtu in listOf(23, 185)) {
            val run = pair(mtu)
            assertEquals(
                mapOf(
                    "statuses" to listOf("pairing_confirmed", "wifi_connecting", "wifi_connected", "auth_ok"),
                    "disconnected" to false,
                    "sdk_token" to "sdk-token",
                    "networks" to listOf(mapOf("ssid" to "Use current connection", "rssi" to -40L, "secure" to false)),
                ),
                run.result,
            )
            val saved = run.saved.single()
            assertEquals(listOf("device-access", "device-refresh"), listOf(saved.accessToken, saved.refreshToken))
            assertEquals("vm-1", saved.preferredVmId)
        }
    }

    @Test
    fun `a phone with another transcript is refused`() {
        for (field in listOf("firmware_version", "node_id")) {
            val run = pair(185, field)
            assertEquals(mapOf("statuses" to emptyList<String>(), "disconnected" to true), run.result)
            assertEquals(listOf(300L), run.disconnects)
            assertTrue("TX status suppressed: error_pairing_decrypt" in run.logged)
            assertTrue(run.saved.isEmpty())
        }
    }

    private class Run(
        val result: Map<String, Any?>,
        val saved: List<SetupCredentials>,
        val disconnects: List<Long>,
        val logged: List<String>,
    )

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun pair(mtu: Int, vararg changedField: String): Run {
        val process = PythonTool.start("phone.py", "$mtu", *changedField)
        // Ends a phone that hangs, which ends the reading below.
        val watchdog = thread(isDaemon = true) {
            if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        val toPhone = process.outputStream.bufferedWriter()
        val saved = mutableListOf<SetupCredentials>()
        val disconnects = mutableListOf<Long>()
        val logged = mutableListOf<String>()

        val transport = object : SetupTransport {
            override val mtu = mtu

            override suspend fun sendPackets(packets: List<ByteArray>) = tell(packets.map { "notify ${hex(it)}" })

            override fun disconnect(delayMillis: Long) {
                disconnects += delayMillis
                tell(listOf("disconnect $delayMillis"))
            }

            private fun tell(lines: List<String>) {
                lines.forEach { toPhone.write(it + "\n") }
                toPhone.flush()
            }
        }
        val sink = object : CredentialsSink {
            override suspend fun check(credentials: SetupCredentials) = null

            override fun save(credentials: SetupCredentials) = saved.add(credentials)
        }
        val version = "1.2.3"
        val controller = SetupController(
            pairing = PairingSession(
                nodeId = "gadget-000001", deviceId = "hatch-link:02:00:00:00:00:01", mac = "02:00:00:00:00:01",
                firmwareVersion = version, sdkToken = "sdk-token", clockMillis = { System.nanoTime() / 1_000_000 },
            ),
            nodeId = "gadget-000001", version = version, transport = transport, network = { true }, sink = sink,
            owner = Dispatchers.Default.limitedParallelism(1), log = { logged += it },
        )
        val result = runBlocking {
            val setup = launch(Dispatchers.Default) { controller.run() }
            try {
                process.inputStream.bufferedReader().use { read(it, controller) }
            } finally {
                setup.cancelAndJoin()
            }
        }
        assertEquals(0, process.waitFor())
        watchdog.join()
        return Run(result, saved, disconnects, logged)
    }

    private fun read(fromPhone: BufferedReader, controller: SetupController): Map<String, Any?> {
        while (true) {
            val (verb, value) = checkNotNull(fromPhone.readLine()) { "the phone stopped early" }.split(' ', limit = 2)
            if (verb == "result") return Json.parseObject(value)
            check(verb == "write") { "not a command" }
            controller.onWrite(unhex(value))
        }
    }
}
