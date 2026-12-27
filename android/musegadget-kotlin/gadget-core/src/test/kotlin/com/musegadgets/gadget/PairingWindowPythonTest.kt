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

import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The whole window, on real threads and a fake Bluetooth with threads of its own, against tools/phone.py. */
class PairingWindowPythonTest {
    @Before
    fun `Python has what the phone needs`() = PythonTool.requirePackages("cryptography")

    @Test
    fun `a Python phone pairs through the window`() {
        for (mtu in listOf(23, 185)) {
            val (result, state, record) = pair(mtu)
            assertEquals(listOf("pairing_confirmed", "wifi_connecting", "wifi_connected", "auth_ok"), result["statuses"])
            assertEquals(false, result["disconnected"])
            assertEquals(PairingWindowState.Paired, state)
            assertEquals("device-access", record.pairing?.accessToken)
            assertNull(record.adapterName)
        }
    }

    @Test
    fun `a Python phone with another transcript is disconnected`() {
        val (result, state, record) = pair(23, "node_id")
        assertEquals(mapOf("statuses" to emptyList<String>(), "disconnected" to true), result)
        assertTrue(state is PairingWindowState.Advertising)
        assertNull(record.pairing)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun pair(mtu: Int, vararg changedField: String): Triple<Map<String, Any?>, PairingWindowState, GadgetRecord> {
        // As Android's Binder threads: other threads than the caller's, one callback after the other.
        val binder = Executors.newSingleThreadExecutor()
        val radio = FakeRadio({ binder.execute(it) })
        val store = FakeStore()
        val keeper = StateKeeper(store)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val pairing = GadgetPairing(
            scope, Dispatchers.Default.limitedParallelism(1), radio, keeper, network = { true }, version = "1.2.3",
            clockMillis = { System.nanoTime() / 1_000_000 },
            makeSink = { nodeId, sdkToken ->
                object : CredentialsSink by PairingSink(keeper, MuseApi("test", OkHttpClient()), nodeId, sdkToken) {
                    override suspend fun check(credentials: SetupCredentials) = null
                }
            },
        )
        val process = PythonTool.start("phone.py", "$mtu", *changedField)
        val watchdog = thread(isDaemon = true) {
            if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        val toPhone = process.outputStream.bufferedWriter()
        fun tell(line: String) {
            toPhone.write(line + "\n")
            toPhone.flush()
        }
        try {
            return runBlocking {
                withTimeout(60.seconds) {
                    val window = pairing.open()
                    window.state.first { it is PairingWindowState.Advertising }
                    val server = radio.server
                    server.onNotify = { central, value ->
                        // Without a word, as Android does it.
                        tell("notify ${hex(value.copyOf(minOf(value.size, mtu - 3)))}")
                        binder.execute { server.events.onNotificationSent(central, true) }
                        true
                    }
                    server.onDisconnect = { tell("disconnect 0") }
                    radio.phone.onConnected("synthetic-phone")
                    radio.phone.onMtu("synthetic-phone", mtu)
                    val result = process.inputStream.bufferedReader().use { fromPhone ->
                        var result: Map<String, Any?>? = null
                        while (result == null) {
                            val line = checkNotNull(fromPhone.readLine()) { "the phone stopped early" }
                            val (verb, value) = line.split(' ', limit = 2)
                            if (verb == "result") result = Json.parseObject(value)
                            else binder.execute { server.write("synthetic-phone", unhex(value)) }
                        }
                        result
                    }
                    val state = window.state.first {
                        it == PairingWindowState.Paired || it is PairingWindowState.Advertising
                    }
                    window.close()
                    while (keeper.record?.adapterName != null) delay(10)
                    Triple(result, state, GadgetRecord.decode(store.saved!!))
                }
            }
        } finally {
            process.destroy()
            watchdog.join()
            scope.cancel()
            binder.shutdown()
        }
    }
}
