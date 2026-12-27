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

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.io.Closeable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * What Android tells of the app's default network, made into what [LinkKeeper] needs: null while there is no usable
 * one, and otherwise a number that is new each time one comes, is replaced, or comes back. Android's own handle would not
 * do: a network can be lost and return under the same one.
 *
 * Android makes a validated network the default if it has one. A network that is not validated counts too, but only
 * [later]: Android's check asks servers of Google's, which can be out of reach where Muse's are not. Behind a captive
 * portal the tries fail, for its certificate is not Muse's. A number does not end because the check fails later on.
 */
internal class DefaultNetwork(
    /** Runs a task once a new network has had its time to be validated. */
    private val later: (task: () -> Unit) -> Unit,
    /** Whether there is a connection, which a new number would cut. */
    private val linked: () -> Boolean,
) {
    private val number = MutableStateFlow<Long?>(null)
    private var last = 0L
    private var network: Any? = null

    /** Told apart from an earlier arrival of the same network. */
    private var arrival = Any()
    private var internet = false
    private var validated = false
    private var waited = false
    private var blocked = false

    val state: StateFlow<Long?> = number.asStateFlow()

    /** Android tells next what it can do. */
    @Synchronized
    fun available(network: Any) {
        this.network = network
        internet = false
        validated = false
        waited = false
        blocked = false
        update()
        val arrival = Any().also { arrival = it }
        later { hasWaited(arrival) }
    }

    @Synchronized
    private fun hasWaited(arrival: Any) {
        if (arrival !== this.arrival) return
        waited = true
        update()
    }

    @Synchronized
    fun capable(network: Any, internet: Boolean, validated: Boolean) {
        if (network != this.network) return
        val passed = validated && !this.validated
        this.internet = internet
        this.validated = validated
        // As when a person has signed in to a captive portal: the next try is due now, not after a long pause.
        if (passed && number.value != null && !linked()) number.value = ++last
        update()
    }

    /** Whether Android keeps this app from it, as in Doze. */
    @Synchronized
    fun blocked(network: Any, blocked: Boolean) {
        if (network != this.network) return
        this.blocked = blocked
        update()
    }

    @Synchronized
    fun lost(network: Any) {
        if (network != this.network) return
        this.network = null
        update()
    }

    private fun update() {
        val inUse = number.value
        val usable = network != null && internet && !blocked && (validated || waited || inUse != null)
        number.value = if (usable) inUse ?: ++last else null
    }
}

/** Keeps a [DefaultNetwork] up to date from [open] to [close]. Its changes come on a thread of Android's. */
internal class NetworkMonitor(context: Context, scope: CoroutineScope, linked: () -> Boolean) : Closeable {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val known = DefaultNetwork(
        later = { task ->
            scope.launch {
                delay(VALIDATION_MS)
                task()
            }
        },
        linked = linked,
    )

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = known.available(network)

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = known.capable(
            network,
            internet = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            validated = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        )

        /** Called from Android 10 on. */
        override fun onBlockedStatusChanged(network: Network, blocked: Boolean) = known.blocked(network, blocked)

        override fun onLost(network: Network) = known.lost(network)
    }

    val network: StateFlow<Long?> get() = known.state

    /** Once. Android throws a `RuntimeException` if the app has too many callbacks, or not the permission. */
    fun open() = manager.registerDefaultNetworkCallback(callback)

    override fun close() = manager.unregisterNetworkCallback(callback)

    private companion object {
        /**
         * Android's check takes a second or two where it can pass, and Android itself gives a new network 8 s before it
         * calls it bad (`PROMPT_UNVALIDATED_DELAY_MS`). So this one starts after that, and not beside a check that is
         * about to pass.
         */
        const val VALIDATION_MS = 10_000L
    }
}
