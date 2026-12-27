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

import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch

/** The part of the Muse API that finds and wakes the owner's VMs. */
internal interface VmApi {
    suspend fun fetchVms(accessToken: String, apiUrlV2: String): FetchAnswer

    suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String): WakeAnswer
}

internal class MuseVmApi(private val api: MuseApi) : VmApi {
    override suspend fun fetchVms(accessToken: String, apiUrlV2: String) = api.fetchVms(accessToken, apiUrlV2)

    override suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String) =
        api.wake(accessToken, vmId, apiUrlV2)
}

/**
 * Holds a [LinkSession] whenever the gadget is started, paired and online, and makes a new one whenever it ends. A
 * gadget has one, for the life of the process.
 *
 * [network] is null while the device is not online, and otherwise names the network it uses. It must take a value it
 * never had each time a network comes or is replaced, even by the same one: a connection does not outlive its value.
 *
 * A pairing is ended only through [unpair], by Muse's word on the link, or by the [rotator]: [state] says which it was.
 *
 * [owner] must run one task at a time. [sleep] waits as `delay` does. [log] gets no secrets.
 */
internal class LinkKeeper(
    private val config: GadgetConfig,
    private val commands: CommandRunner,
    private val keeper: StateKeeper,
    private val rotator: TokenRotator,
    private val api: VmApi,
    private val connector: LinkConnector,
    private val network: StateFlow<Long?>,
    private val owner: CoroutineDispatcher,
    private val embeddedSdkToken: String? = null,
    private val monotonicMillis: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
    private val wakes: WakeRules = WakeRules(monotonicMillis),
    private val sleep: suspend (Long) -> Unit = { delay(it) },
    private val log: (String) -> Unit = {},
) {
    private val scope = CoroutineScope(SupervisorJob() + owner)

    /** The parent of everything a [start] starts. An earlier run can still be ending when the next one is asked for. */
    val runs: Job = SupervisorJob()

    /** From one [start] to the [stop] after it. */
    private class Run

    /** What a link is made for. It does not outlive any of these. */
    private data class Purpose(val run: Run, val pairingId: String, val networkId: Long)

    private class Progress(val purpose: Purpose, val state: GadgetState)

    private val shown = MutableStateFlow<GadgetState>(GadgetState.Loading)
    private val pairingInUse = MutableStateFlow<String?>(null)

    /** [pairingInUse] once the record is read. Null until then, when nobody can say whether there is a pairing. */
    private val known = MutableStateFlow<Known?>(null)

    private data class Known(val pairingId: String?)

    /** What there should be a link for now; null if there should be none. */
    private val wanted = MutableStateFlow<Purpose?>(null)

    // What [refresh] reads, with the keeper's state and the network. Guarded by this object's monitor.
    private var started: Run? = null

    /** What the loop last told. It counts only while its purpose is the one [wanted]. */
    private var progress: Progress? = null

    /** The last pairing that was ended here, and why. It counts as gone before the [keeper] has dropped it. */
    private var endedPairing: String? = null
    private var endedReason = NotPairedReason.NoPairing

    /** The record as [refresh] last found it, and why it has no pairing. */
    private var seenRecord: GadgetRecord? = null
    private var notPairedReason = NotPairedReason.NoPairing

    /** Set on a thread of the connector's. */
    @Volatile
    private var socket: LinkSocket? = null

    // Used only on [owner].
    private var warnedOfSdkToken = false

    val state: StateFlow<GadgetState> = shown.asStateFlow()

    /** The id of the pairing, or null if there is none; nothing at all until that is known. It changes before [state]. */
    val pairingId: Flow<String?> = known.filterNotNull().map { it.pairingId }

    init {
        // Unconfined: whoever changes one of these has changed [wanted] and [state] too when that call returns.
        scope.launch(Dispatchers.Unconfined) { keeper.state.collect { refresh() } }
        scope.launch(Dispatchers.Unconfined) { network.collect { refresh() } }
    }

    /**
     * Connects from now on, and does nothing if already started. Reads the saved record first, again and again if the
     * storage fails. Throws `IllegalStateException` if the gadget's declaration does not fit in `link.register`.
     */
    fun start() {
        try {
            LinkRegistration(config, "gadget-000000", commands).encode("0".repeat(36))
        } catch (_: IllegalArgumentException) {
            throw IllegalStateException(
                "the gadget's commands and guide do not fit in a message of ${ControlStream.MAX_OUTBOUND_BYTES} bytes",
            )
        }
        update {
            if (started != null) return
            val run = Run()
            started = run
            val previous = runs.children.toList()
            scope.launch(runs) {
                previous.joinAll()
                keepRunning(run)
            }
        }
    }

    /** Ends the connection. Waits until it is closed and a token rotation under way is saved, for about 10 s at most. */
    suspend fun stop() {
        var running = emptyList<Job>()
        update {
            started = null
            running = runs.children.toList()
        }
        running.forEach { it.cancel() }
        running.joinAll()
        if (!rotator.awaitIdle()) log("stopped while a token rotation was under way")
        keeper.flush()
    }

    /**
     * Forgets the owner, started or not. Muse is not told. True only once the store has no pairing. After false the
     * gadget is unpaired for now, but would be paired again after a restart; or the saved record could not be read, and
     * nothing has changed. Calling this again tries again.
     */
    suspend fun unpair(): Boolean {
        keeper.load()
        while (true) endPairing(keeper.record?.pairing?.pairingId ?: break, NotPairedReason.Unpaired)
        return keeper.record != null && keeper.flush()
    }

    private suspend fun endPairing(pairingId: String, reason: NotPairedReason) {
        markEnded(pairingId, reason)
        keeper.endPairing(pairingId)
    }

    /** Does nothing for a pairing that is not the gadget's any more: Muse's word on it can come after the next one. */
    private fun markEnded(pairingId: String, reason: NotPairedReason) = update {
        if (pairingInUse.value == pairingId) {
            endedPairing = pairingId
            endedReason = reason
        }
    }

    private inline fun update(change: () -> Unit) = synchronized(this) {
        change()
        refresh()
    }

    private fun refresh() = synchronized(this) {
        val stored = keeper.state.value
        val record = (stored as? StoredState.Ready)?.record
        val pairing = record?.pairing?.pairingId
        if (record != null) noteRecord(record)
        val inUse = pairing.takeIf { it != endedPairing }
        val run = started
        val networkId = network.value
        val purpose = if (run != null && inUse != null && networkId != null) Purpose(run, inUse, networkId) else null
        pairingInUse.value = inUse
        if (record != null) known.value = Known(inUse)
        wanted.value = purpose
        shown.value = when {
            stored is StoredState.Unreadable -> GadgetState.Unreadable
            stored is StoredState.Unavailable -> GadgetState.StorageUnavailable
            record == null -> GadgetState.Loading
            pairing == null -> GadgetState.NotPaired(notPairedReason)
            inUse == null -> GadgetState.NotPaired(endedReason)
            run == null -> GadgetState.Stopped
            purpose == null -> GadgetState.Offline(WaitingFor.Network)
            else -> progress?.takeIf { it.purpose == purpose }?.state ?: GadgetState.Offline(WaitingFor.Connection)
        }
    }

    private fun tell(purpose: Purpose, state: GadgetState) = update { progress = Progress(purpose, state) }

    private fun noteRecord(record: GadgetRecord) {
        val before = seenRecord
        seenRecord = record
        if (before == null || record.pairing != null) return
        if (record.identity != before.identity) {
            notPairedReason = NotPairedReason.NoPairing
        } else if (before.pairing != null) {
            // Besides this class only the rotator ends a pairing.
            val endedHere = before.pairing.pairingId == endedPairing
            notPairedReason = if (endedHere) endedReason else NotPairedReason.TokenRevoked
        }
    }

    private suspend fun keepRunning(run: Run) = coroutineScope {
        launch {
            val backoff = Backoff()
            while (keeper.load() is StoredState.Unavailable) sleep(backoff.next())
        }
        while (true) {
            val purpose = wanted.filterNotNull().first { it.run === run }
            whileWanted(purpose) { keepLinked(purpose, wakeScope = this@coroutineScope) }
        }
    }

    private suspend fun whileWanted(purpose: Purpose, block: suspend () -> Unit) = coroutineScope {
        val work = launch { block() }
        val watch = launch {
            wanted.first { it != purpose }
            // Nothing can be said over a network that is gone, so its connection is not closed in good order.
            if (network.value != purpose.networkId) socket?.abort()
            work.cancel()
        }
        work.join()
        watch.cancel()
    }

    private class Pause(val waitingFor: WaitingFor, val millis: Long)

    private suspend fun keepLinked(purpose: Purpose, wakeScope: CoroutineScope) {
        val attempts = Attempts(purpose, wakeScope)
        while (wanted.value == purpose) {
            val pairing = savedPairing(purpose) ?: return
            val pause = try {
                attempts.next(pairing)
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                log("connecting failed: ${error.javaClass.simpleName}")
                Pause(WaitingFor.Connection, attempts.backoff.next())
            } ?: continue
            tell(purpose, GadgetState.Offline(pause.waitingFor))
            log("trying again in ${pause.millis} ms")
            sleep(pause.millis)
        }
    }

    private fun savedPairing(purpose: Purpose) = keeper.record?.pairing?.takeIf { it.pairingId == purpose.pairingId }

    /** The attempts for one purpose. The failures for another say nothing about these. */
    private inner class Attempts(private val purpose: Purpose, private val wakeScope: CoroutineScope) {
        val backoff = Backoff()
        private var tokenRejected = false

        /** Connects once, and gives what to wait for when that is over; null to look at the pairing again at once. */
        suspend fun next(saved: SavedPairing): Pause? {
            warnIfSdkTokenChanged(saved)
            val answer = api.fetchVms(saved.accessToken, saved.apiUrlV2)
            val rejected = answer.status == 401
            val again = rejected && tokenRejected
            tokenRejected = rejected
            when (val decision = rotator.check(saved, answer.status)) {
                TokenDecision.Later -> return Pause(WaitingFor.Token, TokenRotator.RETRY_MS)
                TokenDecision.Revoked, TokenDecision.Replaced -> return null
                // New tokens are tried at once. A server that refuses every one must not make them rotate on.
                is TokenDecision.Use -> if (decision.pairing !== saved) {
                    return if (again) Pause(WaitingFor.Token, backoff.afterRepeatedRejection()) else null
                }
            }
            val vm = Vm.choose(answer.vms, saved.preferredVmId)
            if (vm == null || vm.sessionId.isEmpty()) {
                val answered = answer.status in 200..299
                return Pause(if (answered) WaitingFor.Muse else WaitingFor.Connection, backoff.next())
            }

            var registeredAt: Long? = null
            val end = session(purpose, saved, vm) { registeredAt = monotonicMillis() }
            val lasted = registeredAt?.let { monotonicMillis() - it } ?: 0
            if (end == LinkEnd.UNPAIRED || end == LinkEnd.PAIRING_GONE) return null
            val refused =
                end == LinkEnd.UNAUTHORIZED || end == LinkEnd.FORBIDDEN || end == LinkEnd.REGISTRATION_REFUSED
            if (end == LinkEnd.VM_UNREACHABLE) wakeScope.wake(saved, vm.sessionId)
            return Pause(
                if (end == LinkEnd.VM_UNREACHABLE) WaitingFor.Muse else WaitingFor.Connection,
                backoff.afterSession(lasted, closed = end == LinkEnd.CLOSED, refused = refused),
            )
        }
    }

    private suspend fun session(
        purpose: Purpose, pairing: SavedPairing, vm: Vm, onRegistered: () -> Unit,
    ): LinkEnd {
        val pairingId = pairing.pairingId
        var removed = false
        val events = object : LinkEvents {
            override fun onRegistered() {
                onRegistered.invoke()
                tell(purpose, GadgetState.Connected(null))
            }

            override fun onMuseName(name: String) = tell(purpose, GadgetState.Connected(name))

            override fun onUnpaired(pairingId: String) {
                removed = true
                markEnded(pairingId, NotPairedReason.RemovedByMuse)
            }
        }
        val noiseHost = pairing.noiseHost.takeIf { it.isNotEmpty() && ServerHosts.noiseAllowed(it) }
        val session = LinkSession(
            target = LinkTarget(noiseHost ?: ServerHosts.NOISE_HOST, vm.sessionId, vm.authToken),
            registration = LinkRegistration(config, pairing.nodeId, commands),
            commands = commands,
            pairingId = pairingId,
            currentPairing = pairingInUse,
            connector = { url, bearer, own ->
                connector.connect(url, bearer) {
                    socket = it
                    own(it)
                }
            },
            owner = owner,
            events = events,
            monotonicMillis = monotonicMillis,
            log = log,
        )
        try {
            return coroutineScope {
                val rotation = launch { rotateWhenDue(purpose) }
                try {
                    session.run()
                } finally {
                    rotation.cancel()
                }
            }
        } finally {
            socket = null
            // Also when a stop comes right after the removal.
            if (removed) endPairing(pairingId, NotPairedReason.RemovedByMuse)
        }
    }

    /** A session can last for days, and its access token only for hours. The next connection needs a good one. */
    private suspend fun rotateWhenDue(purpose: Purpose) {
        while (true) {
            sleep(TokenRotator.RETRY_MS)
            val pairing = savedPairing(purpose) ?: return
            if (rotator.isDue(pairing)) rotator.check(pairing, apiStatus(pairing))
        }
    }

    /** Null also for an exception, which must not end the link. */
    private suspend fun apiStatus(pairing: SavedPairing): Int? = try {
        api.fetchVms(pairing.accessToken, pairing.apiUrlV2).status
    } catch (error: Exception) {
        currentCoroutineContext().ensureActive()
        log("the API was not reached: ${error.javaClass.simpleName}")
        null
    }

    /** Does not wait for the answer: the next attempt comes when it is due. */
    private fun CoroutineScope.wake(pairing: SavedPairing, vmId: String) {
        if (!wakes.start(pairing.pairingId, vmId)) return
        // Undispatched, for a job cancelled before it starts would never tell the rules.
        launch(start = CoroutineStart.UNDISPATCHED) {
            var answer: WakeAnswer? = null
            try {
                if (pairingInUse.value != pairing.pairingId) return@launch
                answer = api.wake(pairing.accessToken, vmId, pairing.apiUrlV2)
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                log("waking failed: ${error.javaClass.simpleName}")
            } finally {
                wakes.answered(pairing.pairingId, vmId, answer)
            }
        }
    }

    /** Muse records a device's SDK token only when it pairs. */
    private fun warnIfSdkTokenChanged(pairing: SavedPairing) {
        val token = keeper.record?.sdkToken ?: embeddedSdkToken
        if (warnedOfSdkToken || pairing.sdkTokenHint == SdkToken.hint(token)) return
        warnedOfSdkToken = true
        log("paired with another SDK token than the one set now, which counts only once the gadget is paired again")
    }
}
