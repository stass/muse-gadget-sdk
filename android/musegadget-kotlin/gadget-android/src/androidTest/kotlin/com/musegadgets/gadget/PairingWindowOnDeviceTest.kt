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

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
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
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test

/** The window on the device's own Bluetooth, as far as that goes without a phone. */
@OptIn(ExperimentalCoroutinesApi::class)
class PairingWindowOnDeviceTest {
    private class MemoryStore(var saved: ByteArray?) : StateStore {
        override fun read() = saved

        override fun write(record: ByteArray) {
            saved = record
        }

        override fun erase() {
            saved = null
        }
    }

    private object NoSink : CredentialsSink {
        override suspend fun check(credentials: SetupCredentials) = PairingFailure.AccessRefused

        override fun save(credentials: SetupCredentials) = false
    }

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val radio = AndroidSetupRadio(context)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val identity = Identity("02:00:00:00:00:01")
    private var ownName = ""

    private fun shell(command: String) =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().toString(Charsets.UTF_8) }

    private fun pairing(keeper: StateKeeper) = GadgetPairing(
        scope, Dispatchers.Default.limitedParallelism(1), radio, keeper, network = { true }, version = "1",
        clockMillis = SystemClock::elapsedRealtime, makeSink = { _, _ -> NoSink },
    )

    private fun waitFor(seconds: Int = 15, condition: suspend () -> Boolean) = runBlocking {
        withTimeout(seconds.seconds) { while (!condition()) delay(50) }
    }

    @Before
    fun bluetoothIsOn() {
        val packages = context.packageManager
        assumeTrue("no Bluetooth LE", packages.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE))
        AndroidSetupRadio.runtimePermissions().forEach {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, it)
        }
        assumeTrue("Bluetooth is off", context.getSystemService(BluetoothManager::class.java).adapter.isEnabled)
        ownName = checkNotNull(radio.name())
    }

    @After
    fun end() {
        scope.cancel()
        // After a failure too, or the device keeps the gadget's name.
        if (ownName.isNotEmpty() && radio.name() != ownName) {
            waitFor { radio.setName(ownName) }
            waitFor { radio.name() == ownName }
        }
    }

    @Test
    fun missingPermissionsAreNamed() {
        val refused = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this

            override fun checkSelfPermission(permission: String) = PackageManager.PERMISSION_DENIED
        }
        val expected = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            emptyList()
        } else {
            listOf(
                PairingProblem.MissingPermissions(
                    listOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT),
                ),
            )
        }
        assertEquals(expected, AndroidSetupRadio(refused).problems())
        assertEquals(emptyList<PairingProblem>(), radio.problems())
    }

    @Test
    fun theWindowOpensAndPutsTheNameBack() {
        val store = MemoryStore(null)
        val keeper = StateKeeper(store)
        val pairing = pairing(keeper)
        repeat(2) {
            val window = pairing.open(60.seconds)
            waitFor { window.state.value is PairingWindowState.Advertising }
            assertEquals(identityOf(store).bleName, radio.name())
            assertEquals(ownName, GadgetRecord.decode(store.saved!!).adapterName)
            window.close()
            runBlocking { window.state.first { it is PairingWindowState.Closed } }
            assertEquals(PairingWindowState.Closed(PairingClosedReason.Cancelled), window.state.value)
            assertEquals(ownName, radio.name())
            assertNull(GadgetRecord.decode(store.saved!!).adapterName)
        }
    }

    private fun identityOf(store: MemoryStore) = GadgetRecord.decode(store.saved!!).identity

    @Test
    fun aNameLeftByADeadProcessIsPutBack() {
        val store = MemoryStore(GadgetRecord(identity, adapterName = ownName).encode())
        assertTrue(radio.setName(identity.bleName))
        waitFor { radio.name() == identity.bleName }
        pairing(StateKeeper(store)).restoreName()
        waitFor { radio.name() == ownName && GadgetRecord.decode(store.saved!!).adapterName == null }
    }

    @Test
    fun bluetoothTurnedOffClosesTheWindow() {
        assumeTrue("only where nobody uses Bluetooth", Build.HARDWARE == "ranchu")
        assumeTrue("no shell command for it", Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
        val store = MemoryStore(null)
        val pairing = pairing(StateKeeper(store))
        val window = pairing.open(60.seconds)
        waitFor { window.state.value is PairingWindowState.Advertising }
        try {
            shell("cmd bluetooth_manager disable")
            waitFor { window.state.value == PairingWindowState.Closed(PairingClosedReason.BluetoothOff) }
            assertEquals(listOf(PairingProblem.BluetoothOff), pairing.check())
            assertEquals(ownName, GadgetRecord.decode(store.saved!!).adapterName)
        } finally {
            shell("cmd bluetooth_manager enable")
        }
        waitFor(30) { radio.name() == ownName && GadgetRecord.decode(store.saved!!).adapterName == null }
        waitFor { radio.problems().isEmpty() }
    }
}
