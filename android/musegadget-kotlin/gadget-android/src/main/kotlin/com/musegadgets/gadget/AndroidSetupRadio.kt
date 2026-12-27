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
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import java.util.UUID

/** The device's own Bluetooth. */
// Every permission is checked by problems(), and one taken away later is the SecurityException that callers expect.
@SuppressLint("MissingPermission")
internal class AndroidSetupRadio(context: Context) : SetupRadio {
    private val context = context.applicationContext
    private val manager: BluetoothManager? = context.getSystemService(BluetoothManager::class.java)
    private val adapter: BluetoothAdapter? get() = manager?.adapter

    override fun problems(): List<PairingProblem> {
        val adapter = adapter
        val hasLe = context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        if (adapter == null || !hasLe) return listOf(PairingProblem.BluetoothUnsupported)
        val missing = runtimePermissions().filter {
            context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
        }
        return buildList {
            if (missing.isNotEmpty()) add(PairingProblem.MissingPermissions(missing))
            if (!adapter.isEnabled) {
                add(PairingProblem.BluetoothOff)
            } else if (missing.isEmpty() && adapter.bluetoothLeAdvertiser == null) {
                // isMultipleAdvertisementSupported is not asked: chips that say no can still advertise one thing.
                add(PairingProblem.CannotAdvertise)
            }
        }
    }

    override fun name(): String? = adapter?.name

    override fun setName(name: String): Boolean = adapter?.setName(name) ?: false

    override fun watch(onChange: (on: Boolean) -> Unit): AutoCloseable {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
                val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                onChange(state == BluetoothAdapter.STATE_ON)
            }
        }
        val changes = IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, changes, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(receiver, changes)
        }
        return AutoCloseable { context.unregisterReceiver(receiver) }
    }

    override fun openServer(events: GattEvents): GattServer? {
        val manager = manager ?: return null
        val server = Server(manager, events)
        server.gatt = manager.openGattServer(context, server.callback) ?: return null
        return server
    }

    override fun startAdvertising(onResult: (code: Int) -> Unit): AutoCloseable {
        // Null while Bluetooth is off.
        val advertiser = adapter?.bluetoothLeAdvertiser ?: return AutoCloseable {}.also {
            onResult(AdvertiseCallback.ADVERTISE_FAILED_INTERNAL_ERROR)
        }
        val callback = object : AdvertiseCallback() {
            override fun onStartSuccess(settings: AdvertiseSettings?) = onResult(SetupRadio.ADVERTISING)

            override fun onStartFailure(errorCode: Int) = onResult(errorCode)
        }
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()
        // The same as the Linux client's: 26 of 31 bytes, so the name has to go in the scan response.
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(SERVICE))
            .addManufacturerData(PAIRED_FLAG_COMPANY_ID, byteArrayOf(0))
            .build()
        val scanResponse = AdvertiseData.Builder().setIncludeDeviceName(true).build()
        advertiser.startAdvertising(settings, data, scanResponse, callback)
        return AutoCloseable {
            try {
                advertiser.stopAdvertising(callback)
            } catch (_: IllegalStateException) {
                // Bluetooth is off, and so is the advertisement.
            }
        }
    }

    private class Server(private val manager: BluetoothManager, private val events: GattEvents) : GattServer {
        lateinit var gatt: BluetoothGattServer

        private val tx = BluetoothGattCharacteristic(
            TX,
            BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    CCCD, BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }

        override fun addService(): Boolean {
            val service = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
            service.addCharacteristic(
                BluetoothGattCharacteristic(
                    RX,
                    BluetoothGattCharacteristic.PROPERTY_WRITE or
                        BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                    BluetoothGattCharacteristic.PERMISSION_WRITE,
                ),
            )
            service.addCharacteristic(tx)
            return gatt.addService(service)
        }

        override fun respond(central: Central, requestId: Int, status: Int, offset: Int, value: ByteArray?) {
            gatt.sendResponse(central as BluetoothDevice, requestId, status, offset, value)
        }

        override fun notify(central: Central, value: ByteArray): Boolean =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.notifyCharacteristicChanged(central as BluetoothDevice, tx, false, value) ==
                    BluetoothStatusCodes.SUCCESS
            } else {
                notifyBefore33(central as BluetoothDevice, value)
            }

        @Suppress("DEPRECATION") // The only form there is before API 33.
        private fun notifyBefore33(device: BluetoothDevice, value: ByteArray): Boolean {
            tx.value = value
            return gatt.notifyCharacteristicChanged(device, tx, false)
        }

        override fun isConnected(central: Central): Boolean =
            manager.getConnectionState(central as BluetoothDevice, BluetoothProfile.GATT_SERVER) ==
                BluetoothProfile.STATE_CONNECTED

        override fun disconnect(central: Central) {
            // Android ends a connection only for a server that has asked for it, and the phone made this one. Without
            // connect(), cancelConnection() does nothing and says nothing.
            gatt.connect(central as BluetoothDevice, false)
            gatt.cancelConnection(central)
        }

        override fun type(central: Central): Int = (central as BluetoothDevice).type

        override fun close() = gatt.close()

        /** Its functions run on Binder threads. They may start before `openGattServer` returns. */
        val callback = object : BluetoothGattServerCallback() {
            override fun onServiceAdded(status: Int, service: BluetoothGattService?) =
                events.onServiceAdded(status == BluetoothGatt.GATT_SUCCESS)

            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> events.onConnected(device)
                    BluetoothProfile.STATE_DISCONNECTED -> events.onDisconnected(device)
                }
            }

            override fun onMtuChanged(device: BluetoothDevice, mtu: Int) = events.onMtu(device, mtu)

            override fun onCharacteristicReadRequest(
                device: BluetoothDevice, requestId: Int, offset: Int, characteristic: BluetoothGattCharacteristic,
            ) = events.onRead(device, requestId, target(characteristic), offset)

            override fun onDescriptorReadRequest(
                device: BluetoothDevice, requestId: Int, offset: Int, descriptor: BluetoothGattDescriptor,
            ) = events.onRead(device, requestId, target(descriptor), offset)

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
                preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
            ) = events.onWrite(
                device,
                GattWrite(
                    requestId, target(characteristic), preparedWrite, responseNeeded, offset, value ?: ByteArray(0),
                ),
            )

            override fun onDescriptorWriteRequest(
                device: BluetoothDevice, requestId: Int, descriptor: BluetoothGattDescriptor,
                preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
            ) = events.onWrite(
                device,
                GattWrite(requestId, target(descriptor), preparedWrite, responseNeeded, offset, value ?: ByteArray(0)),
            )

            override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) =
                events.onExecuteWrite(device, requestId, execute)

            override fun onNotificationSent(device: BluetoothDevice, status: Int) =
                events.onNotificationSent(device, status == BluetoothGatt.GATT_SUCCESS)
        }

        private fun target(characteristic: BluetoothGattCharacteristic) = when (characteristic.uuid) {
            RX -> GattTarget.RX
            TX -> GattTarget.TX
            else -> GattTarget.OTHER
        }

        private fun target(descriptor: BluetoothGattDescriptor) =
            if (descriptor.uuid == CCCD) GattTarget.CCCD else GattTarget.OTHER
    }

    companion object {
        val SERVICE: UUID = UUID.fromString("7fdd3d1c-38ea-46cf-8b46-314ecf5f240c")
        val RX: UUID = UUID.fromString("4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01")
        val TX: UUID = UUID.fromString("d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c")
        val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        /** The unassigned company id. Its one byte is what the apps read as "paired already": 0, for no. */
        const val PAIRED_FLAG_COMPANY_ID = 0xFFFF

        /** What a person must allow. Before API 31 the permissions of the manifest are enough. */
        fun runtimePermissions(): List<String> =
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) emptyList()
            else listOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
    }
}
