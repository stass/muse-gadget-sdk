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

import java.math.BigInteger
import java.nio.charset.CharacterCodingException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECPrivateKeySpec
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingTest {
    private val vectors = Vectors.linux("link_pairing_v5.json").objects("vectors")
    private val app = vectors.first { it["community"] == true && it["pairing_policy"] == "confirm_app" }
    private var now = 1_000_000L

    // Vectors

    @Test
    fun `transcript and keys match every vector`() {
        assertEquals(5, vectors.size)
        for (v in vectors) {
            val transcript = transcript(v)
            assertEquals(v["transcript"], transcript)
            val hash = sha256(transcript.toByteArray())
            assertEquals(v["transcript_hash"], Base64Url.encode(hash))

            val peer = P256.decodePoint(Base64Url.decode(v["mobile_pub"]))
            assertEquals(v["mobile_pub"], Base64Url.encode(P256.encodePoint(peer)))
            val secret = P256.agree(deviceKey(v).private, peer)
            assertEquals(v["ecdh_secret_hex"], hex(secret))

            val keys = keys(v, hash)
            assertEquals(v["mobile_tx_key_hex"], hex(keys.mobileTx))
            assertEquals(v["mobile_rx_key_hex"], hex(keys.mobileRx))
            assertEquals(v["session_id"], Base64Url.encode(keys.sessionId))

            val record = Base64Url.decode(v["client_finished_ciphertext"]) + Base64Url.decode(v["client_finished_tag"])
            val opened = Pairing.crypt(
                Cipher.DECRYPT_MODE, keys.mobileTx, Pairing.Direction.TO_DEVICE, 0, v.text("session_id"), record,
            )
            assertEquals(v["client_finished_plaintext"], String(opened))
        }
    }

    @Test
    fun `any changed transcript field changes the hash and the keys`() {
        val hash = sha256(transcript(app).toByteArray())
        for (field in listOf(
            "device_id", "node_id", "mac", "firmware_version", "mobile_pub", "device_pub", "mobile_nonce", "device_nonce",
        )) {
            val changed = sha256(transcript(app + (field to app.text(field) + "x")).toByteArray())
            assertNotEquals(hex(hash), hex(changed))
            assertNotEquals(hex(keys(app, hash).mobileTx), hex(keys(app, changed).mobileTx))
        }
        val device = device(app + ("firmware_version" to "9.9.9"))
        val ready = device.handleHello(hello())
        // With the session id made to match, it is the key that differs.
        refused(device, finishedRecord() + ("session_id" to ready["session_id"]))
    }

    @Test
    fun `transcript refuses combinations that do not exist`() {
        for (change in listOf(
            mapOf("community" to false, "pairing_auth_epoch" to 1L), // confirm_app is for community devices only
            mapOf("pairing_auth_epoch" to 1L), mapOf("pairing_policy" to "none"), mapOf("mac" to ""),
        )) assertThrows(IllegalArgumentException::class.java) { transcript(app + change) }
    }

    // The handshake

    @Test
    fun `hello gives the vector's pairing_ready`() {
        assertEquals(
            linkedMapOf(
                "type" to "pairing_ready", "version" to 5, "device_id" to app["device_id"], "node_id" to app["node_id"],
                "mac" to app["mac"], "model" to "hatch_link", "firmware_version" to app["firmware_version"],
                "pairing_auth" to "none", "pairing_auth_epoch" to 0, "pairing_policy" to "confirm_app",
                "device_pub" to app["device_pub"], "device_nonce" to app["device_nonce"],
                "transcript_hash" to app["transcript_hash"], "session_id" to app["session_id"],
            ),
            device().handleHello(hello()),
        )
        // A version sent as 5.0 is still 5, as in Python.
        device().handleHello(hello("version" to 5.0))
    }

    @Test
    fun `hello refuses invalid input`() {
        val point = Base64Url.decode(app["mobile_pub"])
        val offCurve = point.copyOf().also { it[64] = (it[64].toInt() xor 1).toByte() }
        for (change in listOf(
            "version" to 4L, "version" to "5", "version" to true, "version" to null,
            "pairing_auth" to "fleet_ecdsa_p256_v1", "pairing_policy" to "confirm_press", "pairing_policy" to null,
            "mobile_pub" to "", "mobile_pub" to null, "mobile_pub" to app.text("mobile_pub") + "=",
            "mobile_pub" to Base64Url.encode(byteArrayOf(4) + ByteArray(64)),
            "mobile_pub" to Base64Url.encode(byteArrayOf(4) + ByteArray(64) { -1 }),
            "mobile_pub" to Base64Url.encode(byteArrayOf(2) + ByteArray(32)),
            "mobile_pub" to Base64Url.encode(point + 0), "mobile_pub" to Base64Url.encode(offCurve),
            "mobile_pub" to Base64Url.encode(pointWithLargeX()),
            "mobile_nonce" to Base64Url.encode(ByteArray(15)), "mobile_nonce" to 7L,
        )) {
            val device = device()
            val error = assertThrows("$change", PairingException::class.java) { device.handleHello(hello(change)) }
            assertEquals("error_pairing_invalid_hello", error.status)
            assertEquals(PairingState.IDLE, device.state)
        }
    }

    @Test
    fun `the whole handshake with real keys`() {
        val phone = P256.generate()
        val device = PairingSession("node", "id", "mac", "", null, { now })
        val nonce = ByteArray(16) { it.toByte() }
        val ready = device.handleHello(
            hello("mobile_pub" to Base64Url.encode(P256.encodePoint(phone.public as ECPublicKey)),
                "mobile_nonce" to Base64Url.encode(nonce)),
        )
        assertEquals("unknown", ready["firmware_version"])
        val secret = P256.agree(phone.private, P256.decodePoint(Base64Url.decode(ready["device_pub"])))
        val keys = Pairing.deriveKeys(
            secret, nonce, Base64Url.decode(ready["device_nonce"]), Base64Url.decode(ready["transcript_hash"]),
        )
        val mobile = Mobile(keys)
        val command = Json.parseObject(device.decrypt(mobile.seal("""{"action":"pairing_client_finished"}""")))
        assertNotEquals(0L, device.handleClientFinished(command))
        assertTrue(device.confirmed)
    }

    @Test
    fun `records to the phone count up, and pairing_confirmed carries the SDK token`() {
        val (device, mobile, generation) = confirmed(token = "tok")
        val first = device.encryptStatus("pairing_confirmed", generation)!!
        val second = device.encryptStatus("wifi_ok", generation)!!
        assertEquals(listOf("0", "1"), listOf(first["counter"], second["counter"]))
        assertEquals("""{"type":"status","status":"pairing_confirmed","sdk_token":"tok"}""", mobile.open(first))
        assertEquals("""{"type":"status","status":"wifi_ok"}""", mobile.open(second))

        val (plain, other, _) = confirmed(token = null)
        assertEquals("""{"type":"status","status":"pairing_confirmed"}""", other.open(plain.encryptStatus("pairing_confirmed")!!))
    }

    @Test
    fun `messages and records are the bytes Python makes`() {
        val python = Vectors.own("pairing.json")
        val device = device(token = "tok")
        assertEquals(python["device_info"], Json.write(device.deviceInfo()))
        assertEquals(python["pairing_ready"], Json.write(device.handleHello(hello())))
        device.handleClientFinished(Json.parseObject(device.decrypt(finishedRecord())))
        val sent = List(257) {
            Json.write(if (it == 0) device.encryptStatus("pairing_confirmed") else device.encryptJson("""{"n":$it}"""))
        }
        val fromDevice = python["from_device"] as Map<*, *>
        assertEquals(4, fromDevice.size)
        for ((n, record) in fromDevice) assertEquals(record, sent[(n as String).toInt()])

        val toDevice = python["to_device"] as Map<*, *>
        assertEquals(3, toDevice.size)
        val mobile = appMobile()
        for (n in 1..256) {
            val made = mobile.seal("""{"n":$n}""")
            val record = toDevice["$n"]?.let { Json.parseObject(it as String) }
            if (record != null) assertEquals(record, made)
            assertEquals("""{"n":$n}""", device.decrypt(record ?: made))
        }
    }

    @Test
    fun `the phone's key is encoded again for the transcript`() {
        // 65 bytes leave two unused bits in the last character; the firmware ignores what they hold.
        val text = app.text("mobile_pub")
        val digits = ('A'..'Z') + ('a'..'z') + ('0'..'9') + '-' + '_'
        val other = text.dropLast(1) + digits[digits.indexOf(text.last()) + 1]
        assertEquals(app["transcript_hash"], device().handleHello(hello("mobile_pub" to other))["transcript_hash"])
    }

    @Test
    fun `every session has its own key and nonce`() {
        val device = PairingSession("node", "id", "mac", "1", null, { now })
        val (first, second) = List(2) { device.handleHello(hello()) }
        for (field in listOf("device_pub", "device_nonce", "session_id")) assertNotEquals(first[field], second[field])
    }

    @Test
    fun `records sealed from several threads never share a counter`() {
        val (device, _, _) = confirmed()
        val pool = Executors.newFixedThreadPool(8)
        try {
            val counters = List(8) {
                pool.submit(Callable { List(500) { device.encryptJson("{}")!!.text("counter").toInt() } })
            }.flatMap { it.get(30, TimeUnit.SECONDS) }
            assertEquals((0 until 4000).toList(), counters.sorted())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `text that UTF-8 cannot carry is not sealed`() {
        val (device, _, _) = confirmed()
        assertThrows(CharacterCodingException::class.java) { device.encryptJson("a\ud800b") }
        assertEquals("0", device.encryptJson("{}")!!["counter"])
    }

    // Records that are refused

    @Test
    fun `a bad record ends the session`() {
        val good = finishedRecord()
        val bitFlipped = { key: String ->
            Base64Url.encode(Base64Url.decode(good[key]).also { it[0] = (it[0].toInt() xor 1).toByte() })
        }
        for (change in listOf(
            "counter" to "1", "counter" to "", "counter" to "-0", "counter" to "+0", "counter" to "0x0", "counter" to " 0",
            "counter" to "\u0660", "counter" to 0L, "counter" to null, "counter" to "18446744073709551616",
            "counter" to "0".repeat(4301),
            "session_id" to "AAAAAAAAAAAAAAAAAAAAAA", "session_id" to null,
            "ciphertext" to bitFlipped("ciphertext"), "ciphertext" to "", "ciphertext" to "A".repeat(16386),
            "tag" to bitFlipped("tag"), "tag" to Base64Url.encode(Base64Url.decode(good["tag"]).copyOf(15)),
        )) {
            val device = device()
            device.handleHello(hello())
            refused(device, good + change)
            refused(device, good) // Nothing is left to open even the right record with.
        }
        val device = device()
        device.handleHello(hello())
        assertEquals("""{"action":"pairing_client_finished"}""", device.decrypt(good + ("counter" to "00")))
    }

    @Test
    fun `replayed and skipped records end the session`() {
        val (replayed, _, generation) = confirmed()
        refused(replayed, finishedRecord())
        assertFalse(replayed.isCurrent(generation))
        val (skipped, mobile, _) = confirmed()
        mobile.seal("{}")
        refused(skipped, mobile.seal("{}"))
    }

    @Test
    fun `text that is not UTF-8 ends the session`() {
        val (device, mobile, _) = confirmed()
        refused(device, mobile.seal(byteArrayOf(0x22, 0xC3.toByte(), 0x22)))
    }

    @Test
    fun `a record without a session is refused`() = refused(device(), finishedRecord())

    @Test
    fun `the first record must be exactly client finished`() {
        for (command in listOf(
            emptyMap(), mapOf("action" to "wifi_scan"), mapOf("action" to "pairing_client_finished", "x" to 1L),
        )) {
            val device = device()
            device.handleHello(hello())
            device.decrypt(finishedRecord())
            assertEquals(0L, device.handleClientFinished(command))
            assertEquals(PairingState.IDLE, device.state)
        }
        val finished = mapOf("action" to "pairing_client_finished")
        val early = device().also { it.handleHello(hello()) }
        assertEquals(0L, early.handleClientFinished(finished))
        val (device, mobile, generation) = confirmed()
        device.decrypt(mobile.seal("""{"action":"pairing_client_finished"}"""))
        assertEquals(0L, device.handleClientFinished(finished))
        assertFalse(device.isCurrent(generation))
        assertFalse(device.confirmed)
    }

    // Time and generations

    @Test
    fun `client finished has 60 seconds`() {
        val inTime = device().also { it.handleHello(hello()) }
        now += 60_000
        inTime.decrypt(finishedRecord())
        val late = device().also { it.handleHello(hello()) }
        now += 60_001
        refused(late, finishedRecord())
    }

    @Test
    fun `a confirmed session has 120 seconds and keeps its generation when they are up`() {
        val (device, _, generation) = confirmed()
        now += 120_000
        assertTrue(device.confirmed)
        now += 1
        assertEquals(PairingState.IDLE, device.state)
        assertNull(device.encryptStatus("x", generation))
        assertTrue(device.isCurrent(generation))
        assertFalse(device.isCurrent(0))
    }

    @Test
    fun `each step has its own time`() {
        val device = device().also { it.handleHello(hello()) }
        now += 50_000
        assertNotEquals(0L, device.handleClientFinished(Json.parseObject(device.decrypt(finishedRecord()))))
        now += 110_000
        val generation = device.markProvisioning()
        now += 120_000
        assertTrue(device.isProvisioning(generation))
        now += 1
        assertFalse(device.isProvisioning(generation))
    }

    @Test
    fun `a new hello replaces the session, and work for the old one is stale`() {
        val (device, _, generation) = confirmed()
        val provisioning = device.markProvisioning()
        assertNotEquals(generation, provisioning)
        assertNull(device.encryptStatus("x", generation))
        device.handleHello(hello())
        assertFalse(device.isCurrent(provisioning))
        assertNull(device.encryptStatus("x", provisioning))
        assertEquals(PairingState.WAIT_CLIENT_FINISHED, device.state)
    }

    @Test
    fun `provisioning needs confirmation`() {
        val device = device().also { it.handleHello(hello()) }
        assertEquals(0L, device.markProvisioning())
    }

    @Test
    fun `only the provisioning session that stands is provisioning`() {
        val (device, _, confirmed) = confirmed()
        assertFalse(device.isProvisioning(confirmed))
        val generation = device.markProvisioning()
        assertEquals(generation, device.markProvisioning())
        assertTrue(device.isProvisioning(generation))
        assertFalse(device.isProvisioning(confirmed))
        assertFalse(device.isProvisioning(0))
        now += 100_000
        assertTrue(device.extendProvisioning(generation))
        now += 100_000
        assertTrue(device.isProvisioning(generation))
        now += 20_001
        assertFalse(device.extendProvisioning(generation))
        assertFalse(device.isProvisioning(generation))

        val (reset, _, _) = confirmed()
        val old = reset.markProvisioning()
        reset.reset()
        assertFalse(reset.isProvisioning(old))
    }

    @Test
    fun `device info advertises community pairing confirmed in the app`() {
        assertEquals(
            mapOf(
                "device_id" to app["device_id"], "mac" to app["mac"], "model" to "hatch_link", "pairing_protocol" to 5,
                "pairing_auth" to "none", "pairing_auth_epoch" to 0, "pairing_policy" to "confirm_app",
            ),
            device().deviceInfo(),
        )
    }

    // The phone

    private class Mobile(private val keys: Pairing.Keys) {
        private val sessionId = Base64Url.encode(keys.sessionId)
        var sent = 0L

        fun seal(text: String) = seal(text.toByteArray())

        fun seal(text: ByteArray): Map<String, Any?> {
            val counter = sent++
            val sealed = Pairing.crypt(
                Cipher.ENCRYPT_MODE, keys.mobileTx, Pairing.Direction.TO_DEVICE, counter, sessionId, text,
            )
            return mapOf(
                "action" to "pairing_encrypted", "session_id" to sessionId, "counter" to "$counter",
                "ciphertext" to Base64Url.encode(sealed.copyOf(sealed.size - 16)),
                "tag" to Base64Url.encode(sealed.copyOfRange(sealed.size - 16, sealed.size)),
            )
        }

        fun open(envelope: Map<String, Any?>): String = String(
            Pairing.crypt(
                Cipher.DECRYPT_MODE, keys.mobileRx, Pairing.Direction.FROM_DEVICE, envelope.text("counter").toLong(),
                sessionId, Base64Url.decode(envelope["ciphertext"]) + Base64Url.decode(envelope["tag"]),
            ),
        )
    }

    private fun hello(vararg changes: Pair<String, Any?>): Map<String, Any?> = mapOf(
        "action" to "pairing_client_hello", "version" to 5L, "pairing_auth" to "none", "pairing_policy" to "confirm_app",
        "mobile_pub" to app["mobile_pub"], "mobile_nonce" to app["mobile_nonce"],
    ) + changes

    private fun finishedRecord(): Map<String, Any?> = mapOf(
        "action" to "pairing_encrypted", "session_id" to app["session_id"], "counter" to "0",
        "ciphertext" to app["client_finished_ciphertext"], "tag" to app["client_finished_tag"],
    )

    private fun device(v: Map<String, Any?> = app, token: String? = null) = PairingSession(
        nodeId = v.text("node_id"), deviceId = v.text("device_id"), mac = v.text("mac"),
        firmwareVersion = v.text("firmware_version"), sdkToken = token, clockMillis = { now },
        generateKey = { deviceKey(v) }, randomBytes = { Base64Url.decode(v["device_nonce"]) },
    )

    private fun confirmed(token: String? = null): Triple<PairingSession, Mobile, Long> {
        val device = device(token = token)
        device.handleHello(hello())
        val generation = device.handleClientFinished(Json.parseObject(device.decrypt(finishedRecord())))
        assertNotEquals(0L, generation)
        return Triple(device, appMobile(), generation)
    }

    private fun appMobile() = Mobile(keys(app, sha256(transcript(app).toByteArray()))).apply { sent = 1 }

    /** A point of the curve whose x is written as x + p, which still fits in 32 bytes for a small x. */
    private fun pointWithLargeX(): ByteArray {
        val curve = P256.parameters.curve
        val p = (curve.field as ECFieldFp).p
        for (x in 0L..100L) {
            val square = BigInteger.valueOf(x).let { it.pow(3) + curve.a * it + curve.b }.mod(p)
            val y = square.modPow((p + BigInteger.ONE).shiftRight(2), p) // A square root, if there is one: p = 3 mod 4.
            if (y.multiply(y).mod(p) != square) continue
            val bytes = { n: BigInteger -> unhex(n.toString(16).padStart(64, '0')) }
            P256.decodePoint(byteArrayOf(4) + bytes(BigInteger.valueOf(x)) + bytes(y))
            return byteArrayOf(4) + bytes(p + BigInteger.valueOf(x)) + bytes(y)
        }
        error("no such point")
    }

    private fun refused(device: PairingSession, envelope: Map<String, Any?>) {
        val error = assertThrows("$envelope", PairingException::class.java) { device.decrypt(envelope) }
        assertEquals("error_pairing_decrypt", error.status)
        assertEquals(PairingState.IDLE, device.state)
    }

    private fun keys(v: Map<String, Any?>, hash: ByteArray) = Pairing.deriveKeys(
        v.hex("ecdh_secret_hex"), Base64Url.decode(v["mobile_nonce"]), Base64Url.decode(v["device_nonce"]), hash,
    )

    private fun deviceKey(v: Map<String, Any?>) = KeyPair(
        P256.decodePoint(Base64Url.decode(v["device_pub"])),
        KeyFactory.getInstance("EC")
            .generatePrivate(ECPrivateKeySpec(BigInteger(1, v.hex("device_private_scalar_hex")), P256.parameters)),
    )

    private fun transcript(v: Map<String, Any?>) = Pairing.transcript(
        community = v["community"] as Boolean, authEpoch = v["pairing_auth_epoch"] as Long,
        policy = v.text("pairing_policy"), deviceId = v.text("device_id"), nodeId = v.text("node_id"), mac = v.text("mac"),
        firmwareVersion = v.text("firmware_version"), mobilePub = v.text("mobile_pub"), devicePub = v.text("device_pub"),
        mobileNonce = v.text("mobile_nonce"), deviceNonce = v.text("device_nonce"),
    )
}
