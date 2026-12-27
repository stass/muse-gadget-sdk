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

import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** What keeps the gadget from being paired now. */
public sealed class PairingProblem {
    /** The app must ask for exactly these runtime permissions. */
    public data class MissingPermissions(public val permissions: List<String>) : PairingProblem()

    /** The device has no Bluetooth Low Energy. */
    public data object BluetoothUnsupported : PairingProblem()

    /** A person has to turn Bluetooth on. */
    public data object BluetoothOff : PairingProblem()

    /** The device's Bluetooth cannot advertise, so no phone could find the gadget. */
    public data object CannotAdvertise : PairingProblem()

    /** See [GadgetState.Unreadable]. */
    public data object StateUnreadable : PairingProblem()

    /** See [GadgetState.StorageUnavailable]. */
    public data object StorageUnavailable : PairingProblem()
}

public enum class PairingClosedReason {
    /** Nobody paired the gadget in time. */
    TimedOut,

    /** The app closed the window, or stopped the gadget. */
    Cancelled,

    /** The gadget has an owner, and the window was not opened to replace the pairing. */
    AlreadyPaired,

    /** Another window is open, and stays open. */
    AlreadyOpen,

    /** A permission is missing, or was taken away. [GadgetPairing.check] names it. */
    PermissionMissing,
    BluetoothUnsupported,

    /** Bluetooth is off, or was turned off while the window was open. */
    BluetoothOff,
    CannotAdvertise,

    /** Android's Bluetooth refused the setup service or the gadget's name. Trying again may help. */
    BluetoothFailed,
    StateUnreadable,
    StorageUnavailable,
}

/** Why a phone that began to pair the gadget did not get through. The window stays open, so it can try again. */
public enum class PairingFailure {
    /** It left, or took too long, before the person confirmed the pairing in the Muse app. */
    NotConfirmed,

    /** The connection to it ended after that, and the gadget does not know why. */
    PhoneLeft,

    /** It took too long after that. */
    TimedOut,

    /** What it sent was damaged, or was not what this version of the SDK expects. */
    NotUnderstood,

    /** This device was not online. */
    NoNetwork,

    /** Muse's servers were not reached, or gave no usable answer. */
    MuseUnreachable,

    /** Muse's servers refused the access that the phone gave the gadget. */
    AccessRefused,

    /** Muse's servers know no Muse that the gadget could connect to. */
    NoMuse,

    /** The gadget could not save the pairing. The device's storage may be full. */
    NotSaved,
}

/** Where a pairing window is. [Paired] and [Closed] are final. */
public sealed class PairingWindowState {
    public data object Starting : PairingWindowState()

    /** Bluetooth refuses to advertise, with Android's error [code], or -1 if it did not answer. It is tried again. */
    public data class BluetoothBusy(public val code: Int) : PairingWindowState()

    /**
     * A phone can find the gadget: in the Muse app, under Settings > Devices, choose [bleName]. The window closes when
     * `SystemClock.elapsedRealtime()` reaches [closesAtMillis]. Without an SDK token the Muse app may refuse the gadget.
     */
    public data class Advertising(
        public val bleName: String,
        public val closesAtMillis: Long,
        public val hasSdkToken: Boolean,
    ) : PairingWindowState()

    public data object PhoneConnected : PairingWindowState()

    /** The phone and the gadget share keys. The person goes on in the Muse app. */
    public data object Confirmed : PairingWindowState()

    /** The gadget has its tokens, tries them and saves them. */
    public data object Saving : PairingWindowState()

    /** The pairing is saved. Bluetooth stops by itself in a moment. An unpairing later does not change this. */
    public data object Paired : PairingWindowState()

    /** Bluetooth has stopped, and nothing about an earlier pairing has changed. */
    public data class Closed(public val reason: PairingClosedReason) : PairingWindowState()
}

/** One time during which a phone can pair the gadget. */
public class PairingWindow internal constructor(start: PairingWindowState = PairingWindowState.Starting) {
    internal val current = MutableStateFlow(start)
    internal val closeRequest = CompletableDeferred<Unit>()

    internal val failure = MutableStateFlow<PairingFailure?>(null)

    public val state: StateFlow<PairingWindowState> = current.asStateFlow()

    /**
     * Why the last phone that tried did not pair the gadget. Null if none has tried, and again as soon as one begins anew
     * or has paired it; it stays null then, whatever a phone does before Bluetooth stops. It is set before [state] tells that the phone has gone, and stays when the window closes, which
     * is no failure of the phone's.
     */
    public val lastFailure: StateFlow<PairingFailure?> = failure.asStateFlow()

    /** Closes the window, unless the gadget is paired by then. [state] tells when that is done. */
    public fun close() {
        closeRequest.complete(Unit)
    }
}

/**
 * Pairs the gadget with the Muse app over Bluetooth, one window at a time. While a window is open, the device's
 * Bluetooth name is the gadget's.
 *
 * [scope] is for this alone. [owner] runs one task at a time. [clockMillis] counts time spent asleep, as in [PairingSession]. [makeSink] gets the
 * node id and the SDK token that the window's phone is told, when the window opens. [bluetooth] also runs one task at a
 * time, and may be blocked for seconds.
 */
public class GadgetPairing internal constructor(
    private val scope: CoroutineScope,
    private val owner: CoroutineDispatcher,
    private val radio: SetupRadio,
    private val keeper: StateKeeper,
    private val network: SetupNetwork,
    private val version: String,
    private val clockMillis: () -> Long,
    private val makeSink: (nodeId: String, sdkToken: String?) -> CredentialsSink,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String) -> Unit = {},
    bluetooth: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1),
) {
    private val open = AtomicReference<PairingWindow?>()
    private val latest = MutableStateFlow<PairingWindow?>(null)

    /**
     * The window that was opened last in this process, also after it has ended, so that a screen that is made again finds
     * it or how it ended. Null if there was none.
     *
     * It tells of that window, and not whether the gadget is paired: one that has ended with [PairingWindowState.Paired]
     * stays so when the gadget is unpaired later. `MuseGadget.state` tells whether it is paired.
     */
    public val window: StateFlow<PairingWindow?> = latest.asStateFlow()

    /** Held by a [reset], and by a window while it reads the record: so none is open with an identity that is erased. */
    private val identity = Mutex()

    private val calls = RadioCalls(bluetooth, log)
    private val name = AdapterName(scope, owner, radio, calls, keeper, clockMillis, log)

    /**
     * What keeps a window from opening now; empty if nothing does. Ask again when a person comes back to the app, and when
     * Android broadcasts `BluetoothAdapter.ACTION_STATE_CHANGED`.
     */
    public fun check(): List<PairingProblem> = listOfNotNull(storageProblem()) + radio.problems()

    private fun storageProblem(): PairingProblem? = when (keeper.state.value) {
        StoredState.Unreadable -> PairingProblem.StateUnreadable
        StoredState.Unavailable -> PairingProblem.StorageUnavailable
        StoredState.NotRead, is StoredState.Ready -> null
    }

    /**
     * Opens a window and returns at once; its state tells the rest. A gadget that has an owner is paired again only
     * with [replace], and its pairing keeps working until the new one is saved. The gadget is then never
     * [GadgetState.NotPaired]; `MuseGadget.pairingId` tells that the pairing is another. While a window is open, what this returns
     * is closed from the start, and [GadgetPairing.window] stays the one that is open.
     */
    public fun open(timeout: Duration = 10.minutes, replace: Boolean = false): PairingWindow {
        require(timeout.isPositive() && timeout.isFinite()) { "timeout must be positive and finite" }
        val window = PairingWindow()
        if (!open.compareAndSet(null, window)) return PairingWindow(closed(PairingClosedReason.AlreadyOpen))
        latest.value = window
        val closesAt = clockMillis() + timeout.inWholeMilliseconds
        var result: PairingWindowState = closed(PairingClosedReason.Cancelled)
        scope.launch(owner) {
            try {
                result = run(window, closesAt, replace)
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                result = closed(failure(error))
            }
        }.invokeOnCompletion {
            open.set(null)
            if (window.current.value != PairingWindowState.Paired) window.current.value = result
        }
        return window
    }

    /** Puts the device's own name back if a window of an earlier process did not. Call once, at the start. */
    internal fun restoreName() {
        scope.launch(owner) {
            keeper.load()
            name.restore()
        }
    }

    /**
     * Ends the open window and waits for that. A name that is still to be put back stays so. Called undispatched, it has
     * ended the window when it first waits.
     */
    internal suspend fun close() {
        val running = scope.coroutineContext.job.children.toList()
        running.forEach { it.cancel() }
        running.joinAll()
        restoreName()
    }

    /** Ends the open window, and erases everything before another one can start. False if the store could not. */
    internal suspend fun reset(): Boolean = identity.withLock {
        close()
        keeper.reset()
    }

    private suspend fun run(window: PairingWindow, closesAt: Long, replace: Boolean): PairingWindowState {
        val record = identity.withLock {
            keeper.load()
            keeper.record
        }
        if (record?.pairing != null && !replace) return closed(PairingClosedReason.AlreadyPaired)
        (storageProblem() ?: calls.call { radio.problems() }.firstOrNull())?.let { return closed(reason(it)) }
        if (record == null) return closed(PairingClosedReason.StorageUnavailable)
        return name.lend { Session(window, record, closesAt).run() }
    }

    private inner class Session(val window: PairingWindow, val record: GadgetRecord, val closesAt: Long) {
        private val end = CompletableDeferred<PairingClosedReason>()
        private val bleName = record.identity.bleName
        private val sdkToken = keeper.sdkToken(record)
        private var pairedAt: Long? = null
        private var watch: AutoCloseable? = null
        private val left = Channel<Unit>(Channel.CONFLATED)

        // What the window's state is made of: how it is found, and how far a phone has come, if there is one.
        private var advertised: PairingWindowState = PairingWindowState.Starting
        private var phone: PairingWindowState? = null

        suspend fun run(): PairingWindowState = coroutineScope {
            val server = BleSetupServer(
                scope = this,
                calls = calls,
                onLeft = { left.trySend(Unit) },
                onLost = {
                    log("the pairing window failed: ${it.javaClass.simpleName}")
                    end.complete(PairingClosedReason.PermissionMissing)
                },
                log = log,
            )
            val controller = controller(server, makeSink(record.identity.nodeId, sdkToken))
            launch {
                server.progress.collectLatest { phone -> phone?.collect { show(state(it)) } ?: show(null) }
            }
            val work = launch { serve(server, controller) }
            launch {
                window.closeRequest.await()
                end.complete(PairingClosedReason.Cancelled)
            }
            launch {
                // In steps, because the wait stands still while the device sleeps.
                while (clockMillis() < closesAt) delay(minOf(closesAt - clockMillis(), DEADLINE_STEP_MS))
                end.complete(PairingClosedReason.TimedOut)
            }
            try {
                closed(end.await())
            } finally {
                end.complete(PairingClosedReason.Cancelled) // For whoever asks whether it has ended.
                withContext(NonCancellable) {
                    // Waits for a save under way, so the gadget may still be paired here, whatever ended the window.
                    work.cancelAndJoin()
                    pairedAt?.let { delay(it + SHUTDOWN_DELAY_MS - clockMillis()) }
                    server.close()
                    watch?.let { calls.finish(it::close) }
                }
                currentCoroutineContext().cancelChildren()
            }
        }

        private fun CoroutineScope.controller(server: BleSetupServer, sink: CredentialsSink) = SetupController(
            pairing = PairingSession(
                nodeId = record.identity.nodeId, deviceId = record.identity.deviceId, mac = record.identity.mac,
                firmwareVersion = version, sdkToken = sdkToken, clockMillis = clockMillis,
            ),
            nodeId = record.identity.nodeId, version = version, transport = server, network = network, sink = sink,
            owner = owner, io = io, log = log,
            // Once the window ends, the phone is sent away, and that is not its failure.
            onFailure = { if (it == null || !end.isCompleted) window.failure.value = it },
            onComplete = {
                pairedAt = clockMillis()
                window.current.value = PairingWindowState.Paired
                launch {
                    delay(SHUTDOWN_DELAY_MS) // The phone still reads the last status.
                    end.complete(PairingClosedReason.Cancelled)
                }
            },
        )

        private suspend fun serve(server: BleSetupServer, controller: SetupController): Unit = coroutineScope {
            try {
                watch = calls.call(abandoned = AutoCloseable::close) {
                    radio.watch { on -> if (!on) end.complete(PairingClosedReason.BluetoothOff) }
                }
                val refused = name.take(bleName)
                if (refused != null) {
                    end.complete(if (refused == PairingClosedReason.BluetoothFailed) refusal() else refused)
                } else if (!server.open(radio, controller) || !name.becomes(bleName)) {
                    end.complete(refusal())
                } else {
                    launch { controller.run() }
                    end.complete(advertise(server))
                }
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                end.complete(failure(error))
            }
        }

        /** Returns why the device cannot advertise at all. */
        private suspend fun advertise(server: BleSetupServer): PairingClosedReason {
            while (true) {
                left.tryReceive() // Those who left before this attempt do not matter to it.
                val startedAt = clockMillis()
                val answer = CompletableDeferred<Int>()
                var advert: AutoCloseable? = null
                val code = try {
                    val code = withTimeoutOrNull(ADVERTISE_TIMEOUT_MS) {
                        // A new attempt each time: Android refuses one it has seen before.
                        advert = calls.call(abandoned = AutoCloseable::close) {
                            radio.startAdvertising { answer.complete(it) }
                        }
                        answer.await()
                    } ?: NO_ANSWER
                    if (code == SetupRadio.ADVERTISING) {
                        log("advertising")
                        advertised = PairingWindowState.Advertising(bleName, closesAt, sdkToken != null)
                        show(phone)
                        // A connection may end the advertising, and Android does not tell.
                        do left.receive() while (server.progress.value != null)
                        delay(startedAt + ADVERTISE_RETRY_MS - clockMillis())
                    }
                    code
                } catch (_: BluetoothHangsException) {
                    NO_ANSWER
                } finally {
                    withContext(NonCancellable) { advert?.let { calls.finish(it::close) } }
                }
                if (code == SetupRadio.ADVERTISING) continue
                log("advertising refused with $code")
                if (code == SetupRadio.UNSUPPORTED) return PairingClosedReason.CannotAdvertise
                if (code == SetupRadio.DATA_TOO_LARGE) return PairingClosedReason.BluetoothFailed
                advertised = PairingWindowState.BluetoothBusy(code)
                show(phone)
                delay(ADVERTISE_RETRY_MS)
            }
        }

        private fun state(progress: SetupProgress): PairingWindowState = when (progress) {
            SetupProgress.NONE, SetupProgress.SESSION -> PairingWindowState.PhoneConnected
            SetupProgress.CONFIRMED -> PairingWindowState.Confirmed
            SetupProgress.CHECKING, SetupProgress.SAVED -> PairingWindowState.Saving
        }

        private fun show(phone: PairingWindowState?) {
            this.phone = phone
            if (pairedAt == null) window.current.value = phone ?: advertised
        }
    }

    private fun closed(reason: PairingClosedReason) = PairingWindowState.Closed(reason)

    private suspend fun failure(error: Exception): PairingClosedReason {
        log("the pairing window failed: ${error.javaClass.simpleName}")
        return if (error is SecurityException) PairingClosedReason.PermissionMissing else refusal()
    }

    /** Why Bluetooth refused something, as far as it can be told. */
    private suspend fun refusal(): PairingClosedReason = try {
        calls.call { radio.problems() }.firstOrNull()?.let(::reason) ?: PairingClosedReason.BluetoothFailed
    } catch (_: BluetoothHangsException) {
        PairingClosedReason.BluetoothFailed
    }

    private fun reason(problem: PairingProblem): PairingClosedReason = when (problem) {
        is PairingProblem.MissingPermissions -> PairingClosedReason.PermissionMissing
        PairingProblem.BluetoothUnsupported -> PairingClosedReason.BluetoothUnsupported
        PairingProblem.BluetoothOff -> PairingClosedReason.BluetoothOff
        PairingProblem.CannotAdvertise -> PairingClosedReason.CannotAdvertise
        PairingProblem.StateUnreadable -> PairingClosedReason.StateUnreadable
        PairingProblem.StorageUnavailable -> PairingClosedReason.StorageUnavailable
    }

    private companion object {
        const val SHUTDOWN_DELAY_MS = 1_500L
        const val DEADLINE_STEP_MS = 10_000L
        const val ADVERTISE_TIMEOUT_MS = 5_000L
        const val ADVERTISE_RETRY_MS = 1_000L
        const val NO_ANSWER = -1
    }
}
