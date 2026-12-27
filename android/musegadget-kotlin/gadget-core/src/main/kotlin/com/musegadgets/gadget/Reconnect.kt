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
import kotlin.random.Random

/** How long the keep-connected loop waits before the next attempt. For one thread. */
internal class Backoff {
    private var failures = 0
    private var floorMillis = 0L

    fun next(): Long {
        val delay = minOf(BASE_MS shl minOf(failures, 16), MAX_MS)
        failures++
        return maxOf(delay, floorMillis)
    }

    /** After the API refused the access token again although it had just been rotated. */
    fun afterRepeatedRejection(): Long {
        floorMillis = REFUSED_MIN_MS
        return next()
    }

    /**
     * After a session that lasted [lastedMillis]. [closed]: it was up and the other side or the network ended it;
     * [refused]: the server did not take the device (401, 403, or a refused registration).
     */
    fun afterSession(lastedMillis: Long, closed: Boolean, refused: Boolean): Long {
        val healthy = lastedMillis >= HEALTHY_SESSION_MS
        if (healthy) {
            failures = 0
            floorMillis = 0
        }
        if (refused) floorMillis = REFUSED_MIN_MS
        return if (healthy && closed) HEALTHY_RECONNECT_MS else next()
    }

    companion object {
        const val BASE_MS = 2_000L
        const val MAX_MS = 60_000L
        const val REFUSED_MIN_MS = 15_000L
        const val HEALTHY_SESSION_MS = 30_000L
        const val HEALTHY_RECONNECT_MS = 1_000L
    }
}

/**
 * When a VM that could not be reached may be woken: at most one wake every 30 s whichever VM, and per VM a longer hold
 * after a refusal or a limit. The holds belong to one pairing; another one starts afresh. For one thread.
 */
internal class WakeRules(
    /** Must count the time the device sleeps, or the holds grow by it. Android passes `SystemClock.elapsedRealtime`. */
    private val monotonicMillis: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
    /** From 0 to 1. Waits run up to a quarter longer, so that devices do not wake their VMs in step. */
    private val jitter: () -> Double = Random::nextDouble,
) {
    private class Hold {
        var until: Long? = null

        /** The last wait after a limit that named none; 0 after the API's word on a wake. */
        var backoffMillis = 0L
    }

    private var owner: String? = null
    private var nextWakeAt: Long? = null
    private var holds = HashMap<String, Hold>()
    private var waiting = false

    /**
     * Runs [send] if a wake may go now, and takes its answer; null if none may. However [send] ends, also by an
     * exception or cancellation, the next wake is not left waiting for it. Prefer this to [start] and [answered].
     */
    suspend fun wake(pairingId: String, vmId: String, send: suspend () -> WakeAnswer): WakeAnswer? {
        if (!start(pairingId, vmId)) return null
        var answer: WakeAnswer? = null
        try {
            return send().also { answer = it }
        } finally {
            answered(pairingId, vmId, answer)
        }
    }

    /** Whether to send a wake now. After true, [answered] must be called, whatever comes of it. */
    fun start(pairingId: String, vmId: String): Boolean {
        if (pairingId != owner) {
            owner = pairingId
            nextWakeAt = null
            holds = HashMap()
        }
        val now = monotonicMillis()
        if (waiting || isAhead(nextWakeAt, now) || isAhead(holds[vmId]?.until, now)) return false
        nextWakeAt = now + jittered(INTERVAL_MS)
        waiting = true
        return true
    }

    /** Takes the answer to the wake that [start] allowed; null if none was sent after all. */
    fun answered(pairingId: String, vmId: String, answer: WakeAnswer?) {
        waiting = false
        if (answer == null || pairingId != owner) return
        val now = monotonicMillis()
        val hold = holds[vmId] ?: Hold().also {
            if (holds.size >= MAX_HOLDS) holds.values.removeAll { held -> !isAhead(held.until, now) }
            holds[vmId] = it
        }
        hold.until = null
        val status = answer.status ?: return
        if (status == 429 || (status == 503 && answer.retryAfterSeconds != null)) {
            hold.until = now + jittered(limitedWait(hold, answer.retryAfterSeconds))
            return
        }
        val refused = status == 401 || status == 403 || status == 404
        if (refused || status in 200..299) hold.backoffMillis = 0
        if (refused) hold.until = now + jittered(REFUSED_INTERVAL_MS)
    }

    private fun limitedWait(hold: Hold, retryAfterSeconds: Long?): Long {
        if (retryAfterSeconds != null) return (retryAfterSeconds * 1000).coerceIn(INTERVAL_MS, LIMITED_MAX_MS)
        val last = if (hold.backoffMillis == 0L) INTERVAL_MS else hold.backoffMillis
        hold.backoffMillis = minOf(last * 2, LIMITED_MAX_MS)
        return hold.backoffMillis
    }

    private fun jittered(millis: Long): Long = millis + (millis / 4 * jitter()).toLong()

    private fun isAhead(at: Long?, now: Long) = at != null && now < at

    companion object {
        const val INTERVAL_MS = 30_000L
        const val REFUSED_INTERVAL_MS = 600_000L
        const val LIMITED_MAX_MS = 3_600_000L
        const val MAX_HOLDS = 64
    }
}
