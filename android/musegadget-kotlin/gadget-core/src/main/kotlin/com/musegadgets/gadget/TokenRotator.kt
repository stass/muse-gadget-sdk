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
import kotlin.math.abs
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.withTimeoutOrNull

/** What to do with a pairing's access token now. */
internal sealed class TokenDecision {
    /** Connect with these tokens: the ones asked about, or rotated ones of the same pairing. */
    class Use(val pairing: SavedPairing) : TokenDecision()

    /** The access token is rejected and there is no new one yet. Ask again in [TokenRotator.RETRY_MS]. */
    object Later : TokenDecision()

    /** The refresh token was refused. The pairing is already gone from the [StateKeeper]. */
    object Revoked : TokenDecision()

    /** The pairing was removed or replaced meanwhile: read the state again. */
    object Replaced : TokenDecision()
}

/**
 * Rotates device tokens. Access tokens live about 4 hours. The server takes a refresh token one rotation behind, never
 * two. So a refresh token is spent only right after the API has answered: in an outage it can be taken and its answer be
 * lost. One that may have been taken goes again only when nothing else will do, and not soon. The journal in the record
 * tells a later start that a request was under way, and since when.
 *
 * A rotation runs in a scope of its own: once started it ends by itself, whatever happens to its caller.
 */
internal class TokenRotator(
    private val keeper: StateKeeper,
    private val api: TokenRefresher,
    private val embeddedSdkToken: String? = null,
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
    /** Must count the time the device sleeps, or the waits grow by it. Android passes `SystemClock.elapsedRealtime`. */
    private val monotonicMillis: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
    private val wallSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    private val log: (String) -> Unit = {},
) {
    private enum class Outcome { ROTATED, REFUSED, NOT_USED, UNANSWERED, REPLACED }

    private class Result(val outcome: Outcome, val rotated: SavedPairing? = null)

    private class Running(val refreshTokenHash: String, val result: Deferred<Result>)

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)

    // Guarded by this object's monitor, which is never held while anything waits.
    private var running: Running? = null
    private var lastAttemptAt: Long? = null
    private var unansweredHash: String? = null
    private var unansweredAt = 0L

    /**
     * What to do after the API has just answered a request with [pairing]'s access token by [apiStatus], null for no
     * answer. A 401 means that only a new token will do. After a success the tokens are rotated if [isDue]. Anything
     * else spends nothing. Joins a rotation of the same token that is under way.
     */
    suspend fun check(pairing: SavedPairing, apiStatus: Int?): TokenDecision {
        val rejected = apiStatus == 401
        if (!rejected && apiStatus !in 200..299) return TokenDecision.Use(pairing)
        val keep = if (rejected) TokenDecision.Later else TokenDecision.Use(pairing)
        val rotation = startOrJoin(pairing, rejected) ?: return keep
        val result = rotation.await()
        return when (result.outcome) {
            Outcome.ROTATED -> TokenDecision.Use(checkNotNull(result.rotated))
            Outcome.REFUSED -> TokenDecision.Revoked
            Outcome.REPLACED -> TokenDecision.Replaced
            Outcome.NOT_USED, Outcome.UNANSWERED -> keep
        }
    }

    /** For a stop: waits for a rotation under way to save. False if it did not within [timeoutMillis]. */
    suspend fun awaitIdle(timeoutMillis: Long = STOP_WAIT_MS): Boolean =
        withTimeoutOrNull(timeoutMillis) {
            scope.coroutineContext.job.children.forEach { it.join() }
            true
        } ?: false

    /**
     * Whether the tokens are old and may be rotated now, while the access token still works. Not if the refresh token
     * may have been taken already: that would risk the pairing for nothing.
     */
    fun isDue(pairing: SavedPairing): Boolean = synchronized(this) {
        pairing.accessTokenSavedAt <= wallSeconds() - ROTATE_AFTER_S &&
            lastAttemptAt?.let { monotonicMillis() - it < RETRY_MS } != true &&
            journalOf(pairing.refreshTokenHash) == null
    }

    private fun journalOf(hash: String) = keeper.record?.rotation?.takeIf { it.refreshTokenHash == hash }

    /** Null: no rotation is due, or none may go yet. */
    private fun startOrJoin(pairing: SavedPairing, rejected: Boolean): Deferred<Result>? = synchronized(this) {
        val hash = pairing.refreshTokenHash
        running?.takeIf { it.refreshTokenHash == hash && it.result.isActive }?.let { return it.result }
        val now = monotonicMillis()
        if (rejected) {
            // Lost again at once, the rotation would take the last one the server allows.
            if (unansweredHash == hash && now - unansweredAt < RETRY_MS) return null
            // After a restart only the journal knows of the last attempt.
            if (journalOf(hash)?.let(::isRecent) == true) return null
        } else if (!isDue(pairing)) return null
        lastAttemptAt = now
        val result = scope.async { rotate(pairing, hash).also { noteEnd(it.outcome, hash) } }
        running = Running(hash, result)
        result
    }

    /** A time a little in the future counts too: the clock was corrected. One further off says nothing. */
    private fun isRecent(journal: RotationJournal) = abs(wallSeconds() - journal.startedAt) < RETRY_MS / 1000

    private fun noteEnd(outcome: Outcome, hash: String) = synchronized(this) {
        if (outcome == Outcome.UNANSWERED) {
            unansweredHash = hash
            unansweredAt = monotonicMillis()
        }
    }

    private suspend fun rotate(pairing: SavedPairing, hash: String): Result {
        var changed = false
        var before: RotationJournal? = null
        var sdkToken: String? = null
        val journaled = keeper.update { record ->
            if (!record.holds(pairing)) {
                changed = true
                return@update null
            }
            sdkToken = record.sdkToken ?: embeddedSdkToken
            before = record.rotation?.takeIf { it.refreshTokenHash == hash }
            record.copy(rotation = RotationJournal(hash, wallSeconds()))
        }
        if (changed) return Result(Outcome.REPLACED)
        if (!journaled) {
            log("token rotation not started: its journal cannot be saved")
            return Result(Outcome.NOT_USED)
        }

        val answer = try {
            api.refresh(pairing.refreshToken, pairing.nodeId, pairing.apiUrlV2, sdkToken)
        } catch (error: Throwable) { // Whatever it was, the request may have gone.
            log("token rotation failed: ${error.javaClass.simpleName}")
            RefreshAnswer(null, RefreshAnswer.NO_ANSWER)
        }
        if (answer.tokens != null) return save(pairing, answer.tokens)
        if (answer.status == 401) {
            log("token refused${if (before != null) " after a rotation cut short" else ""}; pairing ended")
            val end = keeper.endPairing(pairing.pairingId)
            return Result(if (end == PairingEnd.OTHER_PAIRING) Outcome.REPLACED else Outcome.REFUSED)
        }
        if (answer.mayHaveRotated) {
            log("token rotation had no usable answer; it is tried again later")
            return Result(Outcome.UNANSWERED)
        }
        // This attempt did not use the token; an earlier one may have.
        keeper.update { if (it.holds(pairing)) it.copy(rotation = before) else null }
        return Result(Outcome.NOT_USED)
    }

    private suspend fun save(pairing: SavedPairing, tokens: TokenPair): Result {
        val rotated = pairing.copy(
            accessToken = tokens.accessToken, refreshToken = tokens.refreshToken, accessTokenSavedAt = wallSeconds(),
        )
        val taken = keeper.takeRotated(pairing, rotated)
        if (taken == RotatedPair.MALFORMED) return Result(Outcome.UNANSWERED)
        if (taken == RotatedPair.TAKEN) {
            for (wait in SAVE_RETRIES_MS) {
                if (!keeper.unsaved.value) break
                delay(wait)
                keeper.flush()
            }
        }
        if (!keeper.isCurrent(pairing.pairingId) || taken == RotatedPair.OTHER_PAIRING) {
            log("pairing changed while its token rotated; the rotated one is not kept")
            return Result(Outcome.REPLACED)
        }
        log("device token rotated${if (keeper.unsaved.value) ", but not saved yet" else ""}")
        return Result(Outcome.ROTATED, rotated)
    }

    companion object {
        const val ROTATE_AFTER_S = 3 * 3600L
        const val RETRY_MS = 300_000L
        const val STOP_WAIT_MS = 8_000L

        /** The waits before a rotated pair is written again. Together well below [STOP_WAIT_MS]. */
        val SAVE_RETRIES_MS = listOf(100L, 400L, 1_500L)
    }
}
