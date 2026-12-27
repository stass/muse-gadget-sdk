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

import java.io.IOException
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SetupControllerTest {
    private val scan = """{"action":"wifi_scan"}"""
    private val getInfo = """{"action":"get_device_info"}"""
    private val finished = """{"action":"pairing_client_finished"}"""
    private val scanResult =
        """{"type":"wifi_scan_result","networks":[{"ssid":"Use current connection","rssi":-40,"secure":false}]}"""
    private val setUp = listOf(status("wifi_connecting"), status("wifi_connected"), status("auth_ok"))

    // Row 3: conversations recorded from the Linux client

    @Test
    fun `conversations equal the recorded ones`() {
        assertEquals(listOf(23L, 185L), SetupVectors.conversations.map { it["mtu"] }.distinct())
        for (conversation in SetupVectors.conversations) {
            val harness = SetupHarness(
                mtu = (conversation["mtu"] as Long).toInt(), sdkToken = conversation.text("sdk_token"),
                reachesVm = { conversation["vm"] as Boolean },
                save = { if (conversation["storage"] as Boolean) true else throw IOException() },
            )
            replay(conversation, harness) { at, step ->
                assertEquals("$at, sent", step.text("device"), harness.packets.joinToString(" ", transform = ::hex))
                assertEquals("$at, disconnects", step["disconnects"], harness.disconnects)
            }
            assertEquals(conversation["saved"], harness.saved.singleOrNull()?.let {
                linkedMapOf(
                    "access_token" to it.accessToken, "refresh_token" to it.refreshToken, "username" to it.username,
                    "api_url" to it.apiUrl, "api_url_v2" to it.apiUrlV2, "noise_host" to it.noiseHost,
                    "preferred_vm_id" to it.preferredVmId,
                )
            })
        }
    }

    @Test
    fun `one bit of the device nonce changes every answer after device info`() {
        val nonce = SetupVectors.deviceNonce.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val conversation = SetupVectors.conversations.first()
        val harness = SetupHarness(mtu = 23, sdkToken = conversation.text("sdk_token"), deviceNonce = nonce)
        var differing = 0
        replay(conversation, harness, checkPhone = false) { _, step ->
            if (step.text("device") != harness.packets.joinToString(" ", transform = ::hex)) differing++
        }
        assertEquals(conversation.objects("steps").size - 1, differing) // All but device_info, which has no nonce.
    }

    private fun replay(
        conversation: Map<String, Any?>,
        harness: SetupHarness,
        checkPhone: Boolean = true,
        check: (String, Map<String, Any?>) -> Unit,
    ) {
        var packets = emptyList<ByteArray>()
        conversation.objects("steps").forEachIndexed { i, step ->
            val at = "${conversation["name"]} at MTU ${conversation["mtu"]}, step $i"
            harness.now = step["now_ms"] as Long
            harness.online = step["online"] as Boolean
            if (step["leave"] == true) {
                harness.controller.onDisconnect()
                packets = emptyList()
            } else if (step["repeat"] != true) {
                val text = step.text("text")
                val message = if (step["sealed"] == true) Json.write(harness.phone.seal(text)) else text
                packets = BleFraming.encode(message.toByteArray(), harness.mtu)
            }
            if (checkPhone) {
                assertEquals("$at, received", step.text("phone"), packets.joinToString(" ", transform = ::hex))
            }
            harness.deliver(packets)
            check(at, step)
        }
    }

    // Row 4: each refusal of the design's section 13, and what is accepted in its place

    @Test
    fun `invalid commands`() {
        for (text in listOf("not JSON", "[]", "\"x\"", " ", "{\"a\":NaN}")) {
            assertEquals(listOf(status("error_invalid_command")), SetupHarness().pair().say(text, sealed = true))
            // As from Linux: few statuses go out in plaintext, and this is not one.
            assertEquals(emptyList<String>(), SetupHarness().say(text))
        }
        val harness = SetupHarness().pair()
        assertEquals(listOf(status("error_invalid_command")), harness.deliver(listOf(byteArrayOf(0x22, -1, 0x22))))
        assertEquals(listOf(scanResult), harness.say(scan, sealed = true))
    }

    @Test
    fun `sensitive actions need encryption`() {
        for (action in listOf(
            "provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth",
        )) {
            assertEquals(listOf("error_encryption_required"), SetupHarness().say("""{"action":"$action"}"""))
            val before = SetupHarness()
            before.say(before.phone.hello())
            assertEquals(
                listOf(status("error_pairing_confirm_required")), before.say("""{"action":"$action"}""", sealed = true),
            )
        }
        assertEquals(listOf(scanResult), SetupHarness().pair().say(scan, sealed = true))
        assertEquals(setUp, SetupHarness().pair().say(provision(), sealed = true))
    }

    @Test
    fun `plaintext after a hello is ignored, except device info`() {
        val harness = SetupHarness().pair()
        for (text in listOf(scan, provision(), finished, """{"action":"x"}""")) {
            assertEquals(emptyList<String>(), harness.say(text))
        }
        assertEquals("device_info", Json.parseObject(harness.say("""{"action":"get_device_info"}""").single())["type"])
        assertEquals(listOf(scanResult), harness.say(scan, sealed = true))
        harness.controller.onDisconnect()
        assertEquals(listOf("error_encryption_required"), harness.say(scan))
    }

    @Test
    fun `an invalid hello`() {
        for (change in listOf(
            "version" to 4, "pairing_auth" to "fleet_ecdsa_p256_v1", "pairing_policy" to "confirm_press",
            "mobile_pub" to Base64Url.encode(byteArrayOf(4) + ByteArray(64)), "mobile_nonce" to "AAAA",
        )) {
            val harness = SetupHarness()
            assertEquals("$change", listOf("error_pairing_invalid_hello"), harness.say(harness.phone.hello(change)))
            val ready = harness.say(harness.phone.hello()).single()
            assertEquals("pairing_ready", Json.parseObject(ready)["type"])
        }
    }

    @Test
    fun `a bad record ends the session and the connection`() {
        val otherTag = Base64Url.encode(ByteArray(16))
        for (change in listOf(
            "session_id" to "AAAAAAAAAAAAAAAAAAAAAA", "counter" to "2", "tag" to otherTag, "x" to 1,
        )) {
            val harness = SetupHarness().pair()
            val answers = harness.say(Json.write(harness.phone.seal(scan) + change))
            if (change.first == "x") {
                assertEquals(listOf(scanResult), answers)
                assertEquals(emptyList<Long>(), harness.disconnects)
            } else {
                decryptError(harness, answers)
            }
        }
        val late = SetupHarness().pair()
        late.now += 120_000
        assertEquals(listOf(scanResult), late.say(scan, sealed = true))
        late.now += 1
        decryptError(late, late.say(scan, sealed = true))
        // Without a hello before it, the phone can be told.
        assertEquals(listOf("error_pairing_decrypt"), SetupHarness().say("""{"action":"pairing_encrypted"}"""))
    }

    @Test
    fun `the first record must be client finished`() {
        for (first in listOf("""{"action":"pairing_client_finished","x":1}""", scan)) {
            val harness = SetupHarness()
            harness.say(harness.phone.hello())
            var answers = harness.say(first, sealed = true)
            if (first == scan) answers = harness.say(finished, sealed = true)
            decryptError(harness, answers)
        }
        val harness = SetupHarness(sdkToken = "tok")
        harness.say(harness.phone.hello())
        assertEquals(
            listOf("""{"type":"status","status":"pairing_confirmed","sdk_token":"tok"}"""),
            harness.say(finished, sealed = true),
        )
    }

    /** The keys are gone and plaintext is no longer allowed, so the phone gets only the disconnect, as from Linux. */
    private fun decryptError(harness: SetupHarness, answers: List<String>) {
        assertEquals(emptyList<String>(), answers)
        assertEquals("TX status suppressed: error_pairing_decrypt", harness.logged.last())
        assertEquals(listOf(300L), harness.disconnects)
        assertEquals(PairingState.IDLE, harness.pairing.state)
    }

    @Test
    fun `provisioning needs device tokens and Wi-Fi strings`() {
        for (change in listOf(
            "access_token" to "", "access_token" to null, "refresh_token" to "", "refresh_token" to 1,
            "token_type" to "user", "token_type" to null, "ssid" to null, "ssid" to 1, "password" to null,
        )) refusedThenAccepted("error_missing_credentials", change)
        assertEquals(setUp, SetupHarness().pair().say(provision("ssid" to "", "password" to ""), sealed = true))
    }

    @Test
    fun `provisioning names only Muse's servers`() {
        for (url in listOf(
            "https://example.com", "http://api.muse.ai", "https://api.muse.ai/", "https://api.muse.ai.example.com",
            "https://api.muse.ai@example.com", "HTTPS://api.muse.ai", "https://api.muse.ai:443", " ",
        )) {
            refusedThenAccepted("error_invalid_host", "api_url" to url)
            refusedThenAccepted("error_invalid_host", "api_url_v2" to url)
        }
        for (host in listOf(
            "example.com", "https://hatch.metaaivm.com", "x.hatch.metaaivm.com", "hatch.metaaivm.com:443",
        )) {
            refusedThenAccepted("error_invalid_host", "noise_host" to host)
        }
        for (url in listOf("", "https://api.muse.ai", "https://hatch-api.meta.ai")) {
            val command = provision("api_url" to url, "api_url_v2" to url, "noise_host" to "hatch.metaaivm.com")
            assertEquals(setUp, SetupHarness().pair().say(command, sealed = true))
        }
    }

    @Test
    fun `names that only look like Muse's servers`() {
        val api = "https://api.muse.ai"
        val noise = "hatch.metaaivm.com"
        val apiLike = listOf("https://API.muse.ai", "https://api%2emuse.ai", "https://api.muse.\uff41i",
            "https://\u0430pi.muse.ai", "https:\\\\api.muse.ai", "https://api\uff0emuse.ai")
        val noiseLike = listOf("Hatch.metaaivm.com", "hatch%2emetaaivm.com", "hatch.metaaivm.\uff43om",
            "h\u0430tch.metaaivm.com", "hatch\\metaaivm.com", "hatch\uff0emetaaivm.com")
        for (url in around(api) + apiLike) {
            refusedThenAccepted("error_invalid_host", "api_url" to url)
            refusedThenAccepted("error_invalid_host", "api_url_v2" to url)
        }
        for (host in around(noise) + noiseLike) refusedThenAccepted("error_invalid_host", "noise_host" to host)
    }

    /** [name] with something added that a URL parser or a trim might drop. */
    private fun around(name: String): List<String> =
        listOf(".", " ", "\t", "\n", "\r", "\u0000", "\\", "?", "#", "/", "?@example.com", "#@example.com",
            "\\@example.com", "\\.example.com", "%2e", "%00").map { name + it } + listOf(" $name", "\t$name", "\n$name")

    private fun refusedThenAccepted(status: String, change: Pair<String, Any?>) {
        val harness = SetupHarness().pair()
        assertEquals("$change", listOf(status(status)), harness.say(provision(change), sealed = true))
        assertEquals(PairingState.READY, harness.pairing.state)
        assertTrue(harness.saved.isEmpty())
        assertEquals(setUp, harness.say(provision(), sealed = true))
        assertEquals(1, harness.saved.size)
    }

    @Test
    fun `one provisioning at a time`() {
        val check = CompletableDeferred<Boolean>()
        val harness = SetupHarness(reachesVm = check::await).pair()
        assertEquals(setUp.take(2), harness.say(provision(), sealed = true))
        assertEquals(listOf(status("error_operation_in_progress")), harness.say(provision(), sealed = true))
        assertEquals(listOf(scanResult), harness.say(scan, sealed = true))
        check.complete(true)
        assertEquals(listOf(status("auth_ok")), harness.answers())
        assertEquals(1, harness.saved.size)
        assertEquals(1, harness.completed)
        assertEquals(setUp, harness.say(provision(), sealed = true))
    }

    @Test
    fun `a token without a VM`() {
        for (check in listOf<suspend () -> Boolean>(
            { false }, { throw IOException("secret") }, { withTimeout(0) { true } },
        )) {
            val harness = SetupHarness(reachesVm = check).pair()
            assertEquals(setUp.take(2) + status("auth_failed"), harness.say(provision(), sealed = true))
            assertEquals(listOf(500L), harness.disconnects)
            assertTrue(harness.saved.isEmpty())
            assertEquals(0, harness.completed)
            assertFalse(harness.logged.any { "secret" in it })
        }
    }

    @Test
    fun `a pairing that cannot be saved`() {
        for (save in listOf<(SetupCredentials) -> Boolean>({ false }, { throw IOException("secret") })) {
            val harness = SetupHarness(save = save).pair()
            assertEquals(setUp.take(2) + status("error_storage"), harness.say(provision(), sealed = true))
            assertEquals(listOf(500L), harness.disconnects)
            assertEquals(0, harness.completed)
            assertFalse(harness.logged.any { "secret" in it })
        }
    }

    @Test
    fun `unknown actions`() {
        for (action in listOf("\"x\"", "7", "\"provision\"", "\"pairing_client_hello\"", "\"pairing_encrypted\"")) {
            assertEquals(
                listOf(status("error_unknown_action")),
                SetupHarness().pair().say("""{"action":$action}""", sealed = true),
            )
        }
        assertEquals(emptyList<String>(), SetupHarness().say("""{"action":"x"}"""))
    }

    // Beyond the table

    @Test
    fun `offline, setup fails but may be tried again`() {
        val harness = SetupHarness().pair().apply { online = false }
        assertEquals(listOf("""{"type":"wifi_scan_result","networks":[]}"""), harness.say(scan, sealed = true))
        repeat(2) {
            harness.now += 100_000 // Each try gives the session another 120 s.
            assertEquals(
                listOf(status("wifi_connecting"), status("wifi_failed")), harness.say(provision(), sealed = true),
            )
            assertEquals(emptyList<Long>(), harness.disconnects)
        }
        harness.now += 100_000
        harness.online = true
        assertEquals(setUp, harness.say(provision(), sealed = true))
    }

    @Test
    fun `nothing is saved for a phone that left, and its failure does not touch the next one`() {
        val check = CompletableDeferred<Boolean>()
        val harness = SetupHarness(reachesVm = check::await).pair()
        harness.say(provision(), sealed = true)
        harness.controller.onDisconnect()
        harness.answers()
        harness.pair()
        check.complete(true)
        assertEquals(emptyList<String>(), harness.answers())
        assertTrue(harness.saved.isEmpty())
        assertEquals(emptyList<Long>(), harness.disconnects)
        assertEquals(setUp, harness.say(provision(), sealed = true))
    }

    @Test
    fun `a session that expires during the token check saves nothing and is disconnected`() {
        val check = CompletableDeferred<Boolean>()
        val harness = SetupHarness(reachesVm = check::await).pair()
        harness.say(provision(), sealed = true)
        harness.now += 120_001
        check.complete(true)
        assertEquals(emptyList<String>(), harness.answers())
        assertTrue(harness.saved.isEmpty())
        assertEquals(listOf(500L), harness.disconnects)
    }

    @Test
    fun `cancelling ends a token check, but not a save`() {
        val checking = SetupHarness(reachesVm = CompletableDeferred<Boolean>()::await).pair()
        checking.say(provision(), sealed = true)
        checking.job.cancel()
        assertEquals(emptyList<String>(), checking.answers())
        assertTrue(checking.job.isCompleted)
        assertTrue(checking.saved.isEmpty())

        lateinit var saving: SetupHarness
        saving = SetupHarness(save = { saving.job.cancel(); true }).pair()
        assertEquals(setUp, saving.say(provision(), sealed = true))
        assertEquals(1, saving.completed)
        assertTrue(saving.job.isCompleted)
    }

    @Test
    fun `the token check and the save run on io, and the end is reported on the owner`() {
        val ran = mutableListOf<String>()
        lateinit var harness: SetupHarness
        fun note(what: String) = ran.add("$what io=${harness.io.running} owner=${harness.dispatcher.running}")
        harness = SetupHarness(
            reachesVm = { note("check") }, save = { note("save") }, onComplete = { note("complete") },
        ).pair()
        assertEquals(setUp, harness.say(provision(), sealed = true))
        assertEquals(
            listOf("check io=true owner=false", "save io=true owner=false", "complete io=false owner=true"), ran,
        )
    }

    @Test
    fun `a save holds no lock`() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            lateinit var harness: SetupHarness
            harness = SetupHarness(save = {
                pool.submit(Callable { harness.pairing.state }).get(5, TimeUnit.SECONDS) == PairingState.PROVISIONING
            }).pair()
            assertEquals(setUp, harness.say(provision(), sealed = true))
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `a disconnect and the next phone wait for a save, which is not reported to that phone`() {
        lateinit var harness: SetupHarness
        harness = SetupHarness(save = {
            val sent = harness.packets.size
            harness.controller.onDisconnect()
            BleFraming.encode(harness.phone.hello().toByteArray(), 185).forEach(harness.controller::onWrite)
            harness.dispatcher.runAll()
            assertEquals(PairingState.PROVISIONING, harness.pairing.state)
            assertEquals(sent, harness.packets.size)
            true
        }).pair()
        val answers = harness.say(provision(), sealed = true)
        assertEquals(setUp.take(2), answers.dropLast(1))
        assertEquals("pairing_ready", Json.parseObject(answers.last())["type"])
        assertEquals(1, harness.saved.size)
        assertEquals(1, harness.completed)
        assertEquals(emptyList<Long>(), harness.disconnects)
        assertEquals(PairingState.WAIT_CLIENT_FINISHED, harness.pairing.state)
    }

    @Test
    fun `a message waits for a save and its report`() {
        lateinit var harness: SetupHarness
        harness = SetupHarness(save = {
            BleFraming.encode(harness.phone.hello().toByteArray(), 185).forEach(harness.controller::onWrite)
            harness.dispatcher.runAll()
            harness.pairing.state == PairingState.PROVISIONING
        }).pair()
        val answers = harness.say(provision(), sealed = true)
        assertEquals(setUp, answers.dropLast(1))
        assertEquals("pairing_ready", Json.parseObject(answers.last())["type"])
    }

    @Test
    fun `auth_ok is never sealed to a newer session`() {
        lateinit var harness: SetupHarness
        harness = SetupHarness(save = {
            harness.pairing.handleHello(Json.parseObject(harness.phone.hello()))
            true
        }).pair()
        val sent = BleFraming.encode(Json.write(harness.phone.seal(provision())).toByteArray(), 185)
        assertEquals(setUp.take(2), harness.deliver(sent))
        assertEquals("TX status suppressed: auth_ok", harness.logged.last())
        assertEquals(1, harness.completed)
    }

    @Test
    fun `nothing is saved if the phone leaves between the check and the save`() {
        val harness = SetupHarness().pair()
        BleFraming.encode(Json.write(harness.phone.seal(provision())).toByteArray(), 185)
            .forEach(harness.controller::onWrite)
        harness.dispatcher.runAll()
        harness.io.runAll()
        harness.controller.onDisconnect()
        harness.answers()
        assertTrue(harness.saved.isEmpty())
        assertEquals(emptyList<Long>(), harness.disconnects)
    }

    @Test
    fun `a check that ignores cancellation saves nothing and does not hold up the next phone`() {
        val check = CompletableDeferred<Boolean>()
        val stubborn: suspend () -> Boolean = { withContext(NonCancellable) { check.await() } }
        val cancelled = SetupHarness(reachesVm = stubborn).pair()
        cancelled.say(provision(), sealed = true)
        cancelled.job.cancel()
        cancelled.answers()
        val left = SetupHarness(reachesVm = stubborn).pair()
        left.say(provision(), sealed = true)
        left.controller.onDisconnect()
        left.pair()
        check.complete(true)
        for (harness in listOf(cancelled, left)) {
            assertEquals(emptyList<String>(), harness.answers())
            assertTrue(harness.saved.isEmpty())
            assertEquals(0, harness.completed)
        }
        assertTrue(cancelled.job.isCompleted)
    }

    @Test
    fun `messages delivered together are answered in order`() {
        val harness = SetupHarness().pair()
        val both = listOf(provision(), scan).flatMap {
            BleFraming.encode(Json.write(harness.phone.seal(it)).toByteArray(), 185)
        }
        assertEquals(setUp.take(2) + scanResult + setUp.last(), harness.deliver(both))
    }

    @Test
    fun `a message is not continued by the next phone`() {
        val harness = SetupHarness()
        val packets = BleFraming.encode(getInfo.toByteArray(), 23)
        assertEquals(2, packets.size)
        harness.deliver(packets.take(1))
        harness.controller.onDisconnect()
        assertEquals(emptyList<String>(), harness.deliver(packets.drop(1)))
        assertEquals(1, harness.deliver(packets).size)
    }

    @Test
    fun `setup completes after auth_ok, also when that cannot be sent`() {
        lateinit var harness: SetupHarness
        var sentBefore = -1
        harness = SetupHarness(onComplete = { sentBefore = harness.packets.size }).pair()
        assertEquals(setUp, harness.say(provision(), sealed = true))
        assertEquals(harness.packets.size, sentBefore)

        harness = SetupHarness(save = { harness.beforeSend = { throw IOException("secret") }; true }).pair()
        assertEquals(setUp.take(2), harness.say(provision(), sealed = true))
        assertEquals(1, harness.saved.size)
        assertEquals(1, harness.completed)
        assertFalse(harness.logged.any { "secret" in it })
    }

    // A transport that is full

    @Test
    fun `the next message is read only when the transport has taken the last answer`() {
        val harness = SetupHarness()
        var asked = 0
        val room = CompletableDeferred<Unit>()
        harness.beforeSend = { asked++; room.await() }
        assertEquals(emptyList<String>(), harness.deliver(List(3) { getInfo.toByteArray() }))
        assertEquals(1, asked)
        room.complete(Unit)
        assertEquals(3, harness.answers().size)
    }

    @Test
    fun `a phone that writes faster than it is served is disconnected`() {
        val most = 2 * BleFraming.MAX_CHUNKS
        val busy = SetupHarness()
        assertEquals(most, busy.deliver(List(most) { getInfo.toByteArray() }).size)
        assertEquals(emptyList<Long>(), busy.disconnects)

        val harness = SetupHarness()
        val room = CompletableDeferred<Unit>()
        harness.beforeSend = room::await
        harness.deliver(List(1) { getInfo.toByteArray() })
        harness.deliver(List(most) { getInfo.toByteArray() })
        assertEquals(emptyList<Long>(), harness.disconnects)
        harness.deliver(List(2) { getInfo.toByteArray() })
        assertEquals(listOf(0L), harness.disconnects)
        room.complete(Unit)
        assertEquals(emptyList<String>(), harness.answers())

        harness.controller.onDisconnect()
        assertEquals(1, harness.say(getInfo).size)
        // The overflow of a phone that has already left does not disconnect the next one.
        repeat(most + 2) { harness.controller.onWrite(getInfo.toByteArray()) }
        harness.controller.onDisconnect()
        assertEquals(1, harness.say(getInfo).size)
        assertEquals(emptyList<Long>(), harness.disconnects)
    }

    @Test
    fun `a stuck transport stops neither a disconnect nor the end`() {
        val harness = SetupHarness().pair()
        harness.beforeSend = CompletableDeferred<Unit>()::await
        harness.deliver(List(3) { getInfo.toByteArray() })
        harness.controller.onDisconnect()
        harness.answers()
        assertEquals(PairingState.IDLE, harness.pairing.state)
        harness.beforeSend = {}
        harness.pair()
        harness.beforeSend = CompletableDeferred<Unit>()::await
        harness.say(getInfo)
        harness.job.cancel()
        harness.answers()
        assertTrue(harness.job.isCompleted)

        val cancelled = SetupHarness()
        cancelled.beforeSend = { cancelled.job.cancel() }
        assertEquals(1, cancelled.deliver(List(2) { getInfo.toByteArray() }).size)
    }

    @Test
    fun `a stuck report of a save ends with the connection, or in time`() {
        for (saves in listOf(true, false)) for (leaves in listOf(true, false)) {
            lateinit var harness: SetupHarness
            harness = SetupHarness(save = {
                harness.beforeSend = CompletableDeferred<Unit>()::await
                saves
            }).pair()
            harness.say(provision(), sealed = true)
            harness.job.cancel()
            harness.answers()
            assertFalse(harness.job.isCompleted)
            assertEquals(0, harness.completed)
            if (leaves) harness.controller.onDisconnect() else harness.dispatcher.endTimeouts()
            harness.answers()
            assertTrue(harness.job.isCompleted)
            assertEquals(if (saves) 1 else 0, harness.completed)
            assertEquals(if (saves || leaves) emptyList() else listOf(500L), harness.disconnects)
        }
    }

    @Test
    fun `the VM the app names is kept only if it is a VM id`() {
        for ((value, kept) in listOf(
            "4e024627-69ec-4c83-a7fa-9ff8b8d73c61" to true, "x".repeat(64) to true, "" to false, "vm one" to false,
            "x".repeat(65) to false, 42 to false, null to false, "\u00e9" to false,
            "vm\u007f" to false,
        )) {
            val harness = SetupHarness().pair()
            assertEquals(setUp, harness.say(provision("preferred_vm_id" to value), sealed = true))
            if (kept) assertEquals(value, harness.saved.single().preferredVmId)
            else assertNull(harness.saved.single().preferredVmId)
        }
    }

    @Test
    fun `the log and the credentials' text show no contents`() {
        val harness = SetupHarness(sdkToken = "sdk-secret").pair()
        harness.say(provision("username" to "someone"), sealed = true)
        harness.say("""{"action":"device-access"}""", sealed = true)
        assertNotEquals(0, harness.logged.size)
        val text = harness.logged.joinToString("\n") + harness.saved.single()
        for (secret in listOf("device-access", "device-refresh", "sdk-secret", "wifi-secret", "HomeNet", "someone")) {
            assertFalse(secret, secret in text)
        }
    }

    @Test
    fun `a blank token is a failed save, as only a missing one is refused by the Linux client`() {
        for (field in listOf("access_token", "refresh_token")) {
            val store = FakeStore()
            val keeper = StateKeeper(store).also { runBlocking { it.load() } }
            val harness = SetupHarness(save = { keeper.savePairing(it, null, "gadget-abcdef", null, 5) }).pair()
            assertEquals(setUp.take(2) + status("error_storage"), harness.say(provision(field to " "), sealed = true))
            assertEquals(GadgetRecord(keeper.record!!.identity), GadgetRecord.decode(store.saved!!))
        }
    }
}
