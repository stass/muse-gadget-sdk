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

/** A remote device, compared with `equals`. It holds the device's address, so it is never logged. */
internal typealias Central = Any

/**
 * What the device's Bluetooth can do for a pairing window, with none of the rules: those are in [BleSetupServer] and
 * [GadgetPairing]. A call may block for seconds, so all go through [RadioCalls], except [GadgetPairing.check] for the
 * app and what answers an event on its own thread. All but [problems] may throw, above all `SecurityException` when a
 * permission was taken away.
 */
internal interface SetupRadio {
    /** What keeps a window from opening now; empty if nothing does. Never throws. */
    fun problems(): List<PairingProblem>

    /** The adapter's name; null if it cannot be told. */
    fun name(): String?

    /** Asks for another name, which [name] shows a little later. False if refused, as while Bluetooth is off. */
    fun setName(name: String): Boolean

    /** Calls [onChange] from any thread each time Bluetooth goes on or off, until closed. */
    fun watch(onChange: (on: Boolean) -> Unit): AutoCloseable

    /** Null if the system refuses. */
    fun openServer(events: GattEvents): GattServer?

    /**
     * Starts one attempt to advertise the setup service, with the adapter's name as it is now. [onResult] gets
     * [ADVERTISING] or the system's error code, from any thread; it may come late or never. Closing the result stops
     * the attempt, whatever became of it.
     */
    fun startAdvertising(onResult: (code: Int) -> Unit): AutoCloseable

    companion object {
        const val ADVERTISING = 0

        /** Errors that another attempt does not change: the data does not fit, and the chip cannot advertise. */
        const val DATA_TOO_LARGE = 1
        const val UNSUPPORTED = 5
    }
}

internal interface GattServer {
    /** Adds the setup service; [GattEvents.onServiceAdded] follows. False if refused. */
    fun addService(): Boolean

    fun respond(central: Central, requestId: Int, status: Int, offset: Int, value: ByteArray?)

    /** Sends one notification on TX. False if it was not taken; if it was, [GattEvents.onNotificationSent] follows. */
    fun notify(central: Central, value: ByteArray): Boolean

    fun isConnected(central: Central): Boolean

    /** Ends the connection; [GattEvents.onDisconnected] follows. */
    fun disconnect(central: Central)

    /** Android's number for the kind of device: 1 classic Bluetooth, 2 Low Energy, 3 both, 0 unknown. For the log. */
    fun type(central: Central): Int

    fun close()
}

internal enum class GattTarget { RX, TX, CCCD, OTHER }

/** Called from any thread, and as unreliably as Android does: late, twice or not at all. */
internal interface GattEvents {
    fun onServiceAdded(ok: Boolean)

    /** These two come for every device connected to the adapter, whatever it uses. */
    fun onConnected(central: Central)

    fun onDisconnected(central: Central)

    fun onMtu(central: Central, mtu: Int)

    fun onRead(central: Central, requestId: Int, target: GattTarget, offset: Int)

    fun onWrite(central: Central, request: GattWrite)

    /** The end of a series of prepared writes: they are to be joined if [execute], and else dropped. */
    fun onExecuteWrite(central: Central, requestId: Int, execute: Boolean)

    fun onNotificationSent(central: Central, ok: Boolean)
}

internal class GattWrite(
    val requestId: Int,
    val target: GattTarget,
    val prepared: Boolean,
    val needsResponse: Boolean,
    val offset: Int,
    val value: ByteArray,
)

/** The ATT results used. None of those about authentication or encryption, which make a phone start to bond. */
internal object AttStatus {
    const val SUCCESS = 0
    const val READ_NOT_PERMITTED = 2
    const val WRITE_NOT_PERMITTED = 3
    const val REQUEST_NOT_SUPPORTED = 6
    const val INVALID_OFFSET = 7
    const val INVALID_LENGTH = 13
}
