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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class DefaultNetworkTest {
    private val waits = mutableListOf<() -> Unit>()
    private var linked = false
    private val known = DefaultNetwork(later = { waits += it }, linked = { linked })
    private val now get() = known.state.value

    private fun tell(network: String, validated: Boolean) = known.capable(network, internet = true, validated)

    private fun comes(network: String) {
        known.available(network)
        tell(network, true)
    }

    private fun waited() = waits.toList().also { waits.clear() }.forEach { it() }

    @Test
    fun aValidatedNetworkCountsAtOnceAndAnotherLater() {
        assertNull(now)
        known.available("a")
        assertNull(now)
        tell("a", false)
        assertNull(now)
        tell("a", true)
        val first = now
        assertNotNull(first)
        waited()
        assertEquals("nothing new", first, now)

        known.available("b")
        tell("b", false)
        assertNull(now)
        waited()
        assertNotNull(now)
        assertNotEquals(first, now)
    }

    @Test
    fun aNetworkWithoutInternetNeverCounts() {
        known.available("a")
        known.capable("a", internet = false, validated = false)
        waited()
        assertNull(now)
    }

    @Test
    fun theWaitOfAnEarlierArrivalSaysNothing() {
        known.available("a")
        known.lost("a")
        known.available("a")
        tell("a", false)
        waits.removeAt(0)()
        assertNull(now)
        waited()
        assertNotNull(now)
    }

    @Test
    fun aConnectionOutlivesTheCheckAndItsReturn() {
        comes("a")
        val before = now
        linked = true
        tell("a", false)
        assertEquals(before, now)
        tell("a", true)
        assertEquals(before, now)
    }

    @Test
    fun withoutAConnectionAPassedCheckIsReasonToTryAtOnce() {
        known.available("a")
        tell("a", false)
        waited()
        val before = now
        tell("a", true)
        assertNotNull(now)
        assertNotEquals(before, now)
        val after = now
        tell("a", true)
        assertEquals("told again", after, now)
    }

    @Test
    fun everyNetworkHasANumberOfItsOwn() {
        comes("a")
        val seen = mutableListOf(now)
        fun next(what: String, change: () -> Unit) {
            change()
            assertNotNull(what, now)
            assertEquals(what, false, now in seen)
            seen += now
        }
        next("replaced") { comes("b") }
        next("lost and back") {
            known.lost("b")
            assertNull(now)
            comes("b")
        }
        next("no longer blocked") {
            known.blocked("b", true)
            assertNull(now)
            known.blocked("b", false)
        }
    }

    @Test
    fun whatIsToldOfAnEarlierNetworkDoesNotCount() {
        comes("a")
        comes("b")
        val before = now
        known.capable("a", internet = false, validated = false)
        known.blocked("a", true)
        known.lost("a")
        assertEquals(before, now)
    }
}
