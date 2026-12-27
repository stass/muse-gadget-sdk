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

import java.security.SecureRandom
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

/** What is known of the saved record. */
internal sealed class StoredState {
    object NotRead : StoredState()

    /** The store failed. It says nothing about the record: [StateKeeper.load] may do better later. */
    object Unavailable : StoredState()

    /** There is a record and it is damaged. Nothing may be sent or written; only [StateKeeper.reset] ends this. */
    object Unreadable : StoredState()

    class Ready(val record: GadgetRecord) : StoredState()
}

/** How [StateKeeper.endPairing] ended. */
internal enum class PairingEnd {
    ENDED_AND_SAVED,

    /**
     * The pairing is gone from [StateKeeper.state], but the store may still have it: until [StateKeeper.flush] returns
     * true, a restart brings it back.
     */
    ENDED_NOT_SAVED,

    /** That pairing is not the one there is, if there is any. Nothing was changed. */
    OTHER_PAIRING,
}

/** How [StateKeeper.takeRotated] ended. */
internal enum class RotatedPair {
    /** It is in [StateKeeper.state], and in the store unless [StateKeeper.unsaved] says otherwise. */
    TAKEN,

    /** It could not be read back once saved. Nothing was changed. */
    MALFORMED,

    /** The gadget has another pairing, other tokens, or none. Nothing was changed. */
    OTHER_PAIRING,
}

/**
 * The only writer of the [StateStore]. Changes run one at a time and are made on the record as it is then, so none can
 * undo another. [state] changes only after the store has the new record; the exceptions are [endPairing] and
 * [takeRotated], whose changes are facts already.
 *
 * [state] is what the store should have. A write that fails may leave something else there, and [unsaved] says so until
 * a later write has put that right.
 */
internal class StateKeeper(
    private val store: StateStore,
    io: CoroutineDispatcher = Dispatchers.IO,
    private val randomBytes: (Int) -> ByteArray = { ByteArray(it).also(SecureRandom()::nextBytes) },
    /** Blocks the writer, so that nothing is changed meanwhile. */
    private val pause: (Long) -> Unit = Thread::sleep,
    /** The one built into the app. It is never in a record: see [sdkToken]. */
    private val embeddedSdkToken: String? = null,
    private val log: (String) -> Unit = {},
) {
    private val writer = io.limitedParallelism(1)
    private val current = MutableStateFlow<StoredState>(StoredState.NotRead)

    /** Set only on [writer]. */
    private val dirty = MutableStateFlow(false)

    /** Whether the store may have something else than [state]. A restart would then bring that back: see [keepSaved]. */
    val unsaved: StateFlow<Boolean> = dirty.asStateFlow()

    val state: StateFlow<StoredState> = current.asStateFlow()

    val record: GadgetRecord? get() = (current.value as? StoredState.Ready)?.record

    /**
     * The token that counts for [record]: its own, or else the one built into the app. An app that is built again with
     * another one must not find the old one saved, nor lose a token that a person entered and that happens to be the same.
     */
    fun sdkToken(record: GadgetRecord): String? = record.sdkToken ?: embeddedSdkToken

    private val currentToken = MutableStateFlow<SdkTokenState>(SdkTokenState.Unknown)

    /** Of [sdkToken]. It is never behind [state]. */
    val sdkTokenState: StateFlow<SdkTokenState> = currentToken.asStateFlow()

    /** What every action asks right before it acts for the pairing it was started for. Does not block. */
    fun isCurrent(pairingId: String): Boolean = record?.pairing?.pairingId == pairingId

    /** Reads the store, unless that has already succeeded. With no record there, makes a new identity. */
    suspend fun load(): StoredState = onWriter {
        if (record == null) loadNow()
        current.value
    }

    private fun loadNow() {
        val saved = try {
            store.read()
        } catch (error: Throwable) {
            log("the saved state cannot be read: ${error.javaClass.simpleName}")
            val damaged = error is DamagedRecordException
            show(if (damaged) StoredState.Unreadable else StoredState.Unavailable)
            return
        }
        if (saved == null) {
            log("a new install: the gadget gets a new identity")
            adopt(newInstall())
            return
        }
        val read = try {
            StoredState.Ready(GadgetRecord.decode(saved))
        } catch (error: Exception) {
            log("the saved state is damaged: ${error.javaClass.simpleName}")
            StoredState.Unreadable
        }
        show(read)
    }

    /**
     * Saves what [change] makes of the record, or nothing if it gives null. Returns whether the store has the result;
     * if not, or if that cannot be told, the record stays the old one. [change] runs at most once, and not at all
     * without a readable record.
     */
    suspend fun update(change: (GadgetRecord) -> GadgetRecord?): Boolean = onWriter { updateNow(change) }

    /** Null removes the token. Text that gadgets.muse.ai could not have issued is refused. */
    suspend fun setSdkToken(token: String?): Boolean {
        val valid = token?.let(SdkToken::requireValid)
        return onWriter {
            // In the same task, so that whoever loads after this call finds the token.
            if (record == null) loadNow()
            updateNow { it.copy(sdkToken = valid) }
        }
    }

    /**
     * Puts a new pairing in place of the one with id [replacing], or of none, in one write. False if it could not,
     * if another pairing is saved by now, or if [nodeId], which the phone was told, is of an identity that was erased.
     * Blocks, for [CredentialsSink.save]; never call it on the owner's thread.
     *
     * The phone is told the answer at once. So if a fault leaves open which pairing the store has, this reads and writes
     * again for a moment until it knows. If it never does, the answer is false and the old record is [unsaved]: only a
     * restart before it is written again can find the new pairing.
     */
    fun savePairing(
        credentials: SetupCredentials, replacing: String?, nodeId: String, sdkToken: String?, savedAt: Long,
    ): Boolean = runBlocking { onWriter { savePairingNow(credentials, replacing, nodeId, sdkToken, savedAt) } }

    private fun savePairingNow(
        credentials: SetupCredentials, replacing: String?, nodeId: String, sdkToken: String?, savedAt: Long,
    ): Boolean {
        var new: GadgetRecord? = null
        val saved = updateNow { record ->
            // The old pairing may have ended while the window was open; the new one is as good then.
            if (record.pairing != null && record.pairing.pairingId != replacing) {
                log("paired meanwhile; this setup's pairing is not saved")
                return@updateNow null
            }
            if (record.identity.nodeId != nodeId) {
                log("the gadget was reset meanwhile; this setup's pairing is not saved")
                return@updateNow null
            }
            val pairing = SavedPairing(
                pairingId = lowerHex(randomBytes(16)),
                nodeId = nodeId,
                accessToken = credentials.accessToken,
                refreshToken = credentials.refreshToken,
                username = credentials.username,
                apiUrlV2 = credentials.apiUrlV2,
                noiseHost = credentials.noiseHost,
                preferredVmId = credentials.preferredVmId,
                accessTokenSavedAt = savedAt,
                sdkTokenHint = SdkToken.hint(sdkToken),
            )
            record.copy(pairing = pairing, rotation = null).also { new = it }
        }
        return saved || new?.let(::settle) ?: false
    }

    /** Whether the store has [new]; if not, it has [state]'s record again, or that is [unsaved]. */
    private fun settle(new: GadgetRecord): Boolean {
        for (wait in SETTLE_WAITS_MS) {
            if (!dirty.value) return false
            pause(wait)
            if (isStored(new)) {
                hold(new)
                return true
            }
            if (flushNow()) return false
        }
        return false
    }

    private fun isStored(record: GadgetRecord): Boolean = try {
        store.read()?.contentEquals(record.encode()) == true
    } catch (error: Throwable) {
        log("the saved state cannot be checked: ${error.javaClass.simpleName}")
        false
    }

    /**
     * Drops the pairing with this id: unpaired here, removed by Muse, or its tokens refused. It is gone from [state]
     * even if the write fails; [flush] then tries again. Leaves a pairing made meanwhile alone.
     */
    suspend fun endPairing(pairingId: String): PairingEnd = onWriter {
        val record = record
        when {
            record?.pairing?.pairingId != pairingId -> PairingEnd.OTHER_PAIRING
            adopt(record.copy(pairing = null, rotation = null)) -> PairingEnd.ENDED_AND_SAVED
            else -> PairingEnd.ENDED_NOT_SAVED
        }
    }

    /**
     * Puts the tokens of [new] in place of those of [old]. The server has already rotated them, and takes the old
     * refresh token once more at most, so [state] has the new ones even if the write fails; [flush] then tries again.
     */
    suspend fun takeRotated(old: SavedPairing, new: SavedPairing): RotatedPair = onWriter {
        val record = record
        if (record == null || !record.holds(old)) return@onWriter RotatedPair.OTHER_PAIRING
        val next = record.copy(pairing = new, rotation = null)
        try {
            next.encode()
        } catch (error: JsonException) {
            log("the rotated tokens are malformed")
            return@onWriter RotatedPair.MALFORMED
        }
        adopt(next)
        RotatedPair.TAKEN
    }

    /** Writes what an earlier write could not. True if the store is known to have what [state] shows. */
    suspend fun flush(): Boolean = onWriter(::flushNow)

    private fun flushNow(): Boolean = !dirty.value || record?.let(::replace) ?: false

    /** Writes again whatever a fault has kept from the store, soon and then ever less often. Never returns. */
    suspend fun keepSaved() {
        while (true) {
            unsaved.first { it }
            val backoff = Backoff()
            while (!flush()) delay(backoff.next())
        }
    }

    /**
     * Erases everything, the identity included, on a person's request. False if the store could not. Only a Bluetooth name
     * that is still to be put back stays: it is the device's. After false nothing has changed, and what the store may have
     * lost is [unsaved].
     */
    suspend fun reset(): Boolean = onWriter {
        if (record == null) loadNow()
        val before = record
        dirty.value = before != null
        try {
            store.erase()
        } catch (error: Throwable) {
            log("the saved state cannot be erased: ${error.javaClass.simpleName}")
            return@onWriter false
        }
        val named = before?.adapterName?.let { before.nameInItsPlace }
        adopt(newInstall().copy(adapterName = before?.adapterName, gadgetName = named))
        true
    }

    private fun newInstall() = GadgetRecord(Identity.from(randomBytes(6)))

    private fun updateNow(change: (GadgetRecord) -> GadgetRecord?): Boolean {
        val old = record ?: return false
        val next = change(old) ?: return false
        return next === old && !dirty.value || replace(next)
    }

    /** Takes [next] whether or not it can be written now. Returns whether it was. */
    private fun adopt(next: GadgetRecord): Boolean {
        if (replace(next)) return true
        dirty.value = true
        show(StoredState.Ready(next))
        return false
    }

    /** Puts [next] in the store and then in [state], or leaves [state] as it is. */
    private fun replace(next: GadgetRecord): Boolean {
        val bytes = try {
            next.encode()
        } catch (error: JsonException) {
            log("the state was not saved: ${error.javaClass.simpleName}")
            return false
        }
        // Errors too: whatever ended the write, the new record may be in place.
        try {
            store.write(bytes)
        } catch (error: Throwable) {
            log("the state was not saved cleanly: ${error.javaClass.simpleName}")
            val stored = try {
                store.read()
            } catch (unread: Throwable) {
                log("whether it was saved is not known: ${unread.javaClass.simpleName}")
                dirty.value = true
                return false
            }
            if (stored?.contentEquals(bytes) != true) {
                dirty.value = stored?.contentEquals(record?.encode()) != true
                return false
            }
        }
        hold(next)
        return true
    }

    private fun show(next: StoredState) {
        currentToken.value = when (next) {
            is StoredState.Ready ->
                sdkToken(next.record)?.let { SdkTokenState.Present(SdkToken.fingerprint(it)) } ?: SdkTokenState.Missing
            StoredState.NotRead, StoredState.Unavailable, StoredState.Unreadable -> SdkTokenState.Unknown
        }
        current.value = next
    }

    /** The store has [stored]. */
    private fun hold(stored: GadgetRecord) {
        show(StoredState.Ready(stored))
        dirty.value = false
    }

    /** A change that was started is finished, so that the caller's end cannot leave it half known. */
    private suspend fun <T> onWriter(block: () -> T): T = withContext(writer + NonCancellable) { block() }

    private companion object {
        /** The waits before each try to settle a new pairing. The phone is waiting too. */
        val SETTLE_WAITS_MS = listOf(0L, 100L, 400L)
    }
}

/**
 * Saves what setup gives. Made when the setup window opens: only the pairing there was then is replaced. [nodeId] and
 * [sdkToken] are the ones this window's phone is told.
 */
internal class PairingSink(
    private val keeper: StateKeeper,
    private val api: VmApi,
    private val nodeId: String,
    private val sdkToken: String?,
    private val wallSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
) : CredentialsSink {
    constructor(
        keeper: StateKeeper, api: MuseApi, nodeId: String, sdkToken: String?,
        wallSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    ) : this(keeper, MuseVmApi(api), nodeId, sdkToken, wallSeconds)

    private val replacing = keeper.record?.pairing?.pairingId

    override suspend fun check(credentials: SetupCredentials): PairingFailure? {
        val answer = api.fetchVms(credentials.accessToken, credentials.apiUrlV2)
        return when (answer.status) {
            in 200..299 -> PairingFailure.NoMuse.takeIf { answer.vms.isEmpty() }
            401, 403 -> PairingFailure.AccessRefused
            else -> PairingFailure.MuseUnreachable
        }
    }

    override fun save(credentials: SetupCredentials): Boolean =
        keeper.savePairing(credentials, replacing, nodeId, sdkToken, wallSeconds())
}
