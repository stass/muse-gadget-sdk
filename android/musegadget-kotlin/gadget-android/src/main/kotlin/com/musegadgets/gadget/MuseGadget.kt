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

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient

/**
 * This app as a Muse gadget. Make it in `Application.onCreate` with [create], declare its commands, then [start] it: from
 * then on it is connected whenever it is paired and the device is online, for as long as the app's process lives.
 * [MuseGadgetService] keeps the process alive.
 *
 * No function blocks its thread, so all may be called on the main thread. A gadget belongs to one process of the app. If
 * the app has more, `Application.onCreate` runs in each of them: make the gadget in one only. In any other its state is
 * [GadgetState.StorageUnavailable], and it does nothing until the first process has ended.
 *
 * This version of the SDK is for Kotlin only: Java cannot call all of it. Later versions may add to its sealed classes and
 * enums, so give a `when` over one of them an `else`.
 */
public class MuseGadget internal constructor(
    context: Context,
    /** What this gadget was made with. */
    public val config: GadgetConfig,
    parts: Parts,
) {
    /** What the tests replace. */
    internal class Parts(
        val openStore: (Context) -> StateStore = { SealedStore.open(it, log = ::log) },
        val radio: (Context) -> SetupRadio = ::AndroidSetupRadio,
        val apiUrls: Set<String> = ServerHosts.API_URLS,
        val http: () -> OkHttpClient = SystemTrust::client,
        val connector: (OkHttpClient, String) -> LinkConnector = { http, userAgent ->
            OkHttpConnector(http, userAgent, nanoTime = SystemClock::elapsedRealtimeNanos)
        },
        val log: (String) -> Unit = ::log,
    )

    private val app = context.applicationContext ?: context
    private val log = parts.log
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val owner = Dispatchers.Default.limitedParallelism(1)
    private val store = LateStore(log) { parts.openStore(app) }
    private val keeper = StateKeeper(store, embeddedSdkToken = config.embeddedSdkToken, log = log)
    private val monitor = NetworkMonitor(app, scope, ::isLinked)
    private val commands = CommandRunner(monotonicMillis = SystemClock::elapsedRealtime, log = log)

    private class Net(val api: MuseApi, val connector: LinkConnector)

    /** Reads every root certificate, so not on the main thread, nor on [owner]. */
    private val net = lazy {
        val http = parts.http()
        val userAgent = MuseApi.userAgent(SDK_VERSION, Build.MODEL, Build.VERSION.RELEASE)
        Net(MuseApi(userAgent, http, parts.apiUrls, log = log), parts.connector(http, userAgent))
    }

    private suspend fun net(): Net = if (net.isInitialized()) net.value else withContext(Dispatchers.IO) { net.value }

    private val api = object : VmApi, TokenRefresher {
        override suspend fun fetchVms(accessToken: String, apiUrlV2: String) = net().api.fetchVms(accessToken, apiUrlV2)

        override suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String) =
            net().api.wake(accessToken, vmId, apiUrlV2)

        override suspend fun refresh(
            refreshToken: String, deviceId: String, apiUrlV2: String, sdkToken: String?,
        ): RefreshAnswer {
            val api = try {
                net().api
            } catch (error: Exception) {
                log("no trusted roots: ${error.javaClass.simpleName}")
                // Nothing was sent, so the refresh token is as good as before.
                return RefreshAnswer(null, null)
            }
            return api.refresh(refreshToken, deviceId, apiUrlV2, sdkToken)
        }
    }

    private val link = LinkKeeper(
        config, commands, keeper,
        rotator = TokenRotator(keeper, api, config.embeddedSdkToken, monotonicMillis = SystemClock::elapsedRealtime, log = log),
        api = api,
        connector = { url, bearer, own -> net().connector.connect(url, bearer, own) },
        network = monitor.network, owner = owner, embeddedSdkToken = config.embeddedSdkToken,
        monotonicMillis = SystemClock::elapsedRealtime, log = log,
    )

    private fun isLinked(): Boolean = link.state.value is GadgetState.Connected

    /** The open window, and a Bluetooth name that is still to be put back. */
    private val pairingScope = CoroutineScope(SupervisorJob(scope.coroutineContext.job) + Dispatchers.Default)

    /** Set by the first [start]. Guarded by this object's monitor. */
    private var declared = false

    /**
     * What the gadget is doing. It does not tell when one owner takes the place of another: see [pairingId] for when to
     * erase what the app keeps of an owner's.
     */
    public val state: StateFlow<GadgetState> get() = link.state

    /**
     * Names the pairing that the gadget has, and is null when it has none. Each pairing has an id of its own, also one with
     * the same owner again. An id is random, says nothing about the owner, and stays the same after a restart.
     *
     * An app that keeps anything of an owner's stores this beside it. Whenever the id here is not the stored one, the app
     * erases what it keeps, and then stores the new id. [state] is not enough for that: with `open(replace = true)` a new
     * owner takes the place of the last without a [GadgetState.NotPaired], and the process may end before the app has
     * acted on it.
     *
     * A collector gets the id there is, and then each later one; it may miss one that did not last. As long as the gadget
     * cannot tell whether it is paired, in [GadgetState.Loading], [GadgetState.StorageUnavailable] and
     * [GadgetState.Unreadable], it gets nothing, and `first()` waits. So null always means that no Muse owns the gadget.
     */
    public val pairingId: Flow<String?> get() = link.pairingId

    /** Pairs the gadget with a Muse, whether or not the gadget is started. It connects only when it is. */
    public val pairing: GadgetPairing = GadgetPairing(
        pairingScope, owner, parts.radio(app), keeper,
        network = { monitor.network.value != null },
        version = config.version, clockMillis = SystemClock::elapsedRealtime,
        makeSink = { nodeId, sdkToken -> PairingSink(keeper, api, nodeId, sdkToken) },
        log = log,
    )

    /** The SDK token of the gadget's maker. */
    public val sdkToken: GadgetSdkToken = GadgetSdkToken(scope, keeper)

    init {
        scope.launch { watchNetwork() }
        scope.launch { readStore() }
        scope.launch { keeper.keepSaved() }
        scope.launch {
            // It gives up if the record cannot be read, so not before that.
            keeper.state.first { it is StoredState.Ready }
            pairing.restoreName()
        }
    }

    private suspend fun watchNetwork() {
        val backoff = Backoff()
        while (true) {
            try {
                return monitor.open()
            } catch (error: RuntimeException) {
                log("the network cannot be watched: ${error.javaClass.simpleName}")
            }
            delay(backoff.next())
        }
    }

    /**
     * Until it can be read, whether or not the gadget is started: an app that only shows whether it is paired would
     * otherwise never know. A device that was not unlocked since its boot has it locked, and tells when that ends.
     */
    private suspend fun readStore() {
        if (keeper.load() !is StoredState.Unavailable) return
        val unlocked = Channel<Unit>(Channel.CONFLATED)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                unlocked.trySend(Unit)
            }
        }
        val filter = IntentFilter(Intent.ACTION_USER_UNLOCKED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            app.registerReceiver(receiver, filter)
        }
        try {
            val backoff = Backoff()
            // At once, because the unlock may have come just before.
            while (keeper.load() is StoredState.Unavailable) withTimeoutOrNull(backoff.next()) { unlocked.receive() }
        } finally {
            app.unregisterReceiver(receiver)
        }
    }

    /**
     * Declares a command that the gadget's Muse can run. Declare all of them before [start].
     *
     * What the parameters hold is written by a model, and others may have had a hand in it. Declare only what is safe to
     * run at any time, and check every value as if a stranger had sent it.
     *
     * @param name lowercase words joined by dots, such as `lamp.set`: at least two, 64 characters at most. Names that
     * start with `system.`, `file.`, `device.` or `link.` are reserved.
     * @param description tells Muse what the command does and what it returns.
     * @param required the parameters that must be there. Muse gets an error if one is missing or of another type.
     * @param optional the parameters that may be left out, or be null, which is the same.
     * @param timeout from 1 ms to 600 s. When it is over, the handler is cancelled and Muse is told `timeout`.
     * @param handler runs the command. Up to 4 run at once. [CommandCall.unknown] has the names of parameters that came and
     * are not declared.
     * @throws IllegalArgumentException if one of them is not as described, or there is a command of this name.
     * @throws IllegalStateException if the gadget was started before.
     */
    @Synchronized
    public fun command(
        name: String,
        description: String,
        required: Map<String, Param> = emptyMap(),
        optional: Map<String, Param> = emptyMap(),
        timeout: Duration = 30.seconds,
        handler: CommandHandler,
    ) {
        check(!declared) { "declare commands before start()" }
        commands.declare(Command(name, description, required, optional, timeout, handler))
    }

    /**
     * Connects from now on, whenever the gadget is paired and the device is online. Does nothing if it is started.
     *
     * @throws IllegalStateException if the commands and the guide are too long to be sent to Muse: 256 KiB in all.
     */
    @Synchronized
    public fun start() {
        link.start()
        declared = true
    }

    /**
     * Closes the connection and the pairing window. Waits until both are closed and the tokens are saved, for about 10 s
     * at most. The gadget stays paired, and [start] connects it again.
     *
     * The last call counts: after a [start] that comes while this waits, the gadget is started. All of it is done even if
     * the caller is cancelled, which ends only the waiting.
     */
    public suspend fun stop() {
        // Undispatched, so that both have ended their part before this waits and a start() can come.
        val ending = listOf<suspend () -> Unit>(link::stop, pairing::close)
            .map { end -> scope.launch(start = CoroutineStart.UNDISPATCHED) { end() } }
        ending.joinAll()
    }

    /**
     * Forgets the gadget's owner. Muse is not told: the owner removes the gadget in the Muse app too. The SDK token stays.
     *
     * True once the pairing is gone. After false it is still saved and would be back after a restart: call this again.
     */
    public suspend fun unpair(): Boolean = link.unpair()

    /**
     * Erases everything the gadget has saved: the pairing, the SDK token, and the identity that phones know it by. This
     * is the only way out of [GadgetState.Unreadable]. Call it only when a person asks for it.
     *
     * An open pairing window is closed first. It is all done even if the caller is cancelled. False if it could not be
     * erased.
     */
    public suspend fun reset(): Boolean = scope.async(start = CoroutineStart.UNDISPATCHED) { pairing.reset() }.await()

    /**
     * Only for an app's own tests, where one process makes the `Application` again and again, as Robolectric does: stops
     * the gadget for good, so that [create] can make another. Do not use this one afterwards. Robolectric calls
     * `Application.onTerminate` after each test, and no device ever does, so that is a good place for
     * `runBlocking { gadget.close() }`. An app calls [stop].
     */
    public suspend fun close(): Unit = withContext(NonCancellable) {
        stop()
        scope.cancel()
        runCatching { monitor.close() }
        store.close()
        current.value = null
        made.set(false)
    }

    public companion object {
        internal const val SDK_VERSION = "0.1.0"

        internal fun log(line: String) {
            Log.i("MuseGadget", line)
        }

        private val made = AtomicBoolean()

        /** The gadget of this process, for [MuseGadgetService] to show. */
        internal val current = MutableStateFlow<MuseGadget?>(null)

        /**
         * Makes the app's gadget. Reads what is saved in the background; until then [MuseGadget.state] is
         * [GadgetState.Loading].
         *
         * @throws IllegalStateException if this process has made one before. There is one for the life of the process,
         * but see [close] for tests.
         */
        @JvmStatic
        public fun create(context: Context, config: GadgetConfig): MuseGadget = create(context, config, Parts())

        internal fun create(context: Context, config: GadgetConfig, parts: Parts): MuseGadget {
            check(made.compareAndSet(false, true)) { "this process has a gadget already; keep the first" }
            return try {
                MuseGadget(context, config, parts).also { current.value = it }
            } catch (error: Throwable) {
                made.set(false)
                throw error
            }
        }
    }
}
