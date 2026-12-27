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

import com.musegadgets.gadget.LoopbackServer.Companion.response
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.UnknownHostException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Call
import okhttp3.Dns
import okhttp3.EventListener
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MuseApiTest {
    private val logged = CopyOnWriteArrayList<String>()

    private fun api(
        vararg servers: String, base: OkHttpClient = OkHttpClient(), timeoutMillis: Long = 15_000,
        totalMillis: Long = 60_000,
    ) = MuseApi(
        "agent", base, allowed = servers.toSet().ifEmpty { ServerHosts.API_URLS }, fetchTimeoutMillis = timeoutMillis,
        wakeTimeoutMillis = timeoutMillis, totalTimeoutMillis = totalMillis, log = { logged += it },
    )

    /** One call, made by both clients. The token names it, so one server can answer all of them. */
    private class Case(
        val call: String, val token: String, val sdkToken: String? = null, val root: String? = null,
        val answer: (LoopbackServer.Request) -> ByteArray,
    )

    private val vmList = """{"vm_list": [
        {"vm_url": "wss://one.example/", "vm_auth_token": "t1", "vm_name": "One", "default": false},
        {"vm_url": "wss://x.example/", "vm_ws_url": "wss://two.example/", "vm_auth_token": "t2", "vm_id": "id-2", "default": 1},
        {"vm_url": "wss://three.example/", "vm_auth_token": ""}, {"vm_auth_token": "t4"}, "text", null,
        {"vm_url": "wss://localhost/", "vm_ws_url": "", "vm_auth_token": "t5", "vm_name": "\u00e9"}]}"""
    private val pair = """{"access_token": "new-a", "refresh_token": "new-r", "expires_in": 14400}"""

    private fun redirect(status: Int, location: String) = response(status, "", "Location: $location")

    private fun cases(here: () -> String, other: String, closed: String): List<Case> {
        val cases = mutableListOf<Case>()
        fun add(call: String, sdkToken: String? = null, root: String? = null, answer: (LoopbackServer.Request) -> ByteArray) {
            cases += Case(call, "synthetic-${cases.size}", sdkToken, root, answer)
        }
        val good = mapOf("fetch" to vmList, "wake" to "{}", "refresh" to """{"payload": $pair}""")
        for ((call, body) in good) {
            add(call) { response(200, body) }
            for (status in listOf(204, 300, 304, 400, 401, 403, 404, 409, 429, 500, 502, 503, 504)) {
                add(call) { response(status) }
            }
            for (wait in listOf("0", "120", "soon")) {
                for (status in listOf(429, 503)) add(call) { response(status, "", "Retry-After: $wait") }
            }
            for (status in listOf(301, 302, 303, 307, 308)) {
                add(call) { if ("moved" in it.target) response(200, body) else redirect(status, "/moved?x=1") }
                add(call) { if ("moved" in it.target) response(200, body) else redirect(status, here() + "/moved") }
                add(call) { redirect(status, "$other/fetch_vms") }
                add(call) { redirect(status, here().replace("http:", "https:") + "/fetch_vms") }
                add(call) { redirect(status, here().replace("//", "//user@") + "/fetch_vms") }
                add(call) { response(status) }
            }
            add(call) { if (it.target == "/h5") response(200, body) else redirect(307, "/h" + (hop(it) + 1)) }
            add(call) { if (it.target == "/h6") response(200, body) else redirect(307, "/h" + (hop(it) + 1)) }
            add(call) { ByteArray(0) }
            add(call) { response(200, body).let { whole -> whole.copyOf(whole.size - 1) } }
            for (bad in listOf("", "not json", "[]", "null", "7", "{}")) add(call) { response(200, bad) }
            add(call) { response(200, byteArrayOf('"'.code.toByte(), -1, '"'.code.toByte())) }
            add(call, root = closed) { response(500) }
        }
        add("fetch") { response(200, """{"error_title": "Sorry", "vm_list": []}""") }
        add("fetch") { response(200, """{"backend_error_code": 5, "vm_list": [{"vm_url": "u", "vm_auth_token": "t"}]}""") }
        add("fetch") { response(200, """{"error_title": "", "backend_error_code": 0, "vm_list": []}""") }
        add("fetch") { response(200, """{"vm_list": {}}""") }
        add("refresh") { response(200, pair) }
        add("refresh", sdkToken = "sdk") { response(200, pair) }
        add("refresh", sdkToken = "") { response(200, pair) }
        add("refresh") { response(200, """{"payload": {"access_token": "a", "refresh_token": ""}}""") }
        return cases
    }

    private fun hop(request: LoopbackServer.Request) = request.target.removePrefix("/h").toIntOrNull() ?: 0

    private suspend fun MuseApi.make(case: Case, root: String): Map<String, Any?> = when (case.call) {
        "fetch" -> fetchVms(case.token, root).let { answer ->
            mapOf(
                "status" to answer.status?.toLong(),
                "vms" to answer.vms.map { listOf(it.url, it.authToken, it.name, it.id, it.isDefault, it.sessionId) },
            )
        }
        "wake" -> wake(case.token, "vm-1", root)
            .let { mapOf("status" to it.status?.toLong(), "retry_after" to it.retryAfterSeconds) }
        else -> refresh(case.token, "gadget-000001", root, case.sdkToken).let { answer ->
            mapOf(
                "status" to answer.status?.toLong(),
                "tokens" to answer.tokens?.let { listOf(it.accessToken, it.refreshToken) },
                "may_have_rotated" to (answer.tokens == null && answer.mayHaveRotated),
            )
        }
    }

    /** All but what differs on purpose: the client's name, and spaces in the JSON. */
    private fun sent(request: LoopbackServer.Request) = listOf(
        request.method, request.target, (request.headers - "user-agent" - "content-length").toSortedMap(),
        if (request.body.isEmpty()) null else Json.parse(request.body),
    )

    @Test
    fun `requests and answers are the ones of the Linux client`() = runBlocking {
        val closed = ServerSocket(0).use { "http://127.0.0.1:${it.localPort}" }
        lateinit var cases: List<Case>
        LoopbackServer { response(200, vmList) }.use { other ->
            LoopbackServer { request ->
                cases.single { it.token == request.bearer.removePrefix("hatch_refresh:") }.answer(request)
            }.use { server ->
                cases = cases({ server.url }, other.url, closed)
                val questions = cases.map {
                    mapOf("call" to it.call, "root" to (it.root ?: server.url), "token" to it.token, "sdk_token" to it.sdkToken)
                }
                val expected = PythonApi.ask("calls" to questions).objects("calls")
                val python = server.requests.groupBy { it.bearer }
                server.requests.clear()

                val api = api(server.url, closed)
                cases.forEachIndexed { i, case ->
                    assertEquals("$i ${case.call}", expected[i], api.make(case, case.root ?: server.url))
                }
                val kotlin = server.requests.groupBy { it.bearer }
                assertEquals(python.keys, kotlin.keys)
                for ((token, requests) in python) assertEquals(token, requests.map(::sent), kotlin[token]!!.map(::sent))
                assertTrue(kotlin.values.all { list -> list.all { it.headers["user-agent"] == "agent" } })
            }
            assertTrue("something went to another origin", other.requests.isEmpty())
        }
        // The other half of "never logged": it does log, and what it logs has none of this.
        assertTrue(logged.size > cases.size)
        for (secret in listOf("synthetic", "new-a", "new-r", "127.0.0.1", "moved", "Sorry", "example")) {
            assertFalse(secret, logged.any { secret in it })
        }
    }

    @Test
    fun `a refresh token with the prefix is not given a second one`() = runBlocking {
        LoopbackServer { response(200, pair) }.use { server ->
            for (token in listOf("r", "hatch_refresh:r")) api(server.url).refresh(token, "gadget-000001", "", null)
            assertEquals(listOf("hatch_refresh:r", "hatch_refresh:r"), server.requests.map { it.bearer })
        }
    }

    @Test
    fun `redirect targets are judged as the Linux client judges them`() {
        val pairs = listOf(
            "https://api.muse.ai/" to "https://api.muse.ai/fetch_vms?x=1",
            "https://api.muse.ai/a" to "https://API.Muse.AI:443/b",
            "http://127.0.0.1:8080/a" to "http://127.0.0.1:8080/b",
            "https://api.muse.ai/" to "http://api.muse.ai",
            "https://api.muse.ai/" to "http://api.muse.ai:443",
            "https://api.muse.ai/" to "https://api.muse.ai:8443",
            "https://api.muse.ai/" to "https://api.muse.ai.example",
            "https://api.muse.ai/" to "https://user@api.muse.ai",
            "https://api.muse.ai/" to "https://:secret@api.muse.ai",
            "https://api.muse.ai/" to "https://api.muse.ai@evil.example",
            "https://api.muse.ai/" to "https://evil.example\\@api.muse.ai",
            "https://api.muse.ai/" to "https://evil.example/@api.muse.ai",
            "https://api.muse.ai/" to "https://evil.example#@api.muse.ai",
            "https://api.muse.ai/" to "https://api.muse.ai:99999",
            "https://api.muse.ai/" to "ftp://api.muse.ai",
            "https://api.muse.ai/" to "https://[api.muse.ai].evil.example",
            "https://api.muse.ai/" to "https://[api.muse.ai]",
            "https://api.muse.ai/" to "https://api.muse.ai]",
            "https://[::1]:8443/a" to "https://[0:0:0:0:0:0:0:1]:8443/b",
            "https://[::1]/" to "https://[::1].evil.example",
            "https://[::1]/" to "https://[::2]",
        )
        val expected = PythonApi.ask("same_origin" to pairs.map { it.toList() })["same_origin"]
        assertEquals(expected, pairs.map { (from, to) -> MuseApi.redirect(from.toHttpUrl(), to, 307, isGet = false) != null })
    }

    @Test
    fun `a target read differently elsewhere still goes only to the origin`() {
        val from = "https://api.muse.ai/fetch_vms".toHttpUrl()
        // Relative to some parsers and absolute to others; what counts is where OkHttp would send it.
        for (target in listOf("//evil.example/x", "\\\\evil.example/x", "https:\\\\evil.example", "///evil.example", "/\\evil.example")) {
            assertNull(target, MuseApi.redirect(from, target, 307, isGet = true))
        }
        for (target in listOf("/x", "x", "?q", "https:/x", "\thttps://api.muse.ai/x ")) {
            assertEquals(target, "api.muse.ai", MuseApi.redirect(from, target, 307, isGet = true)?.host)
        }
    }

    @Test
    fun `a saved server that is not on the list gets nothing`() = runBlocking {
        val asked = CopyOnWriteArrayList<String>()
        val base = OkHttpClient.Builder().dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                asked += hostname
                throw UnknownHostException()
            }
        }).build()
        LoopbackServer { response(200, vmList) }.use { server ->
            val refused = listOf(
                server.url, "https://api.muse.ai.evil.example", "https://api.muse.ai@evil.example",
                "https://evil.example\\@api.muse.ai", "https://evil.example#https://api.muse.ai", "http://evil.example",
            )
            for (saved in refused) {
                assertNull(api(base = base).fetchVms("a", saved).status)
                assertNull(api(base = base).refresh("r", "gadget-000001", saved, null).status)
                assertNull(api(base = base).wake("a", "vm-1", saved).status)
            }
            assertTrue(server.requests.isEmpty())
        }
        assertEquals(setOf("api.muse.ai"), asked.toSet())
        asked.clear()
        api(base = base).fetchVms("a", "https://hatch-api.meta.ai")
        assertEquals(setOf("hatch-api.meta.ai"), asked.toSet())
    }

    @Test
    fun `an answer over the limit is not read`() = runBlocking {
        val padded = { size: Int -> pair.padEnd(size) }
        for ((size, status) in listOf(MuseApi.MAX_BODY_BYTES to 200, MuseApi.MAX_BODY_BYTES + 1 to RefreshAnswer.NO_ANSWER)) {
            LoopbackServer { response(200, padded(size)) }.use { server ->
                assertEquals(status, api(server.url).refresh("r", "gadget-000001", "", null).status)
                assertEquals(1, server.requests.size)
            }
        }
    }

    @Test
    fun `a server that stays silent or trickles is given up`() = runBlocking {
        val release = CountDownLatch(1)
        LoopbackServer { release.await(); ByteArray(0) }.use { server ->
            for (api in listOf(api(server.url, timeoutMillis = 200), api(server.url, totalMillis = 200))) {
                assertEquals(RefreshAnswer.NO_ANSWER, api.refresh("r", "gadget-000001", "", null).status)
                assertNull(api.fetchVms("a", "").status)
                assertNull(api.wake("a", "vm-1", "").status)
            }
            assertEquals(6, server.requests.size)
            release.countDown()
        }
    }

    @Test
    fun `a cancelled call ends at once`() = runBlocking {
        val release = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val base = OkHttpClient.Builder().eventListener(object : EventListener() {
            override fun callFailed(call: Call, ioe: IOException) = closed.countDown()
        }).build()
        LoopbackServer { release.await(); ByteArray(0) }.use { server ->
            val call = launch(Dispatchers.Default) { api(server.url, base = base).fetchVms("a", "") }
            withTimeout(10_000) {
                while (server.requests.isEmpty()) delay(5)
                call.cancelAndJoin()
            }
            assertTrue("the connection is closed too", closed.await(5, TimeUnit.SECONDS))
            release.countDown()
        }
    }

    @Test
    fun `an address that refuses is passed over for the next`() = runBlocking {
        LoopbackServer { response(200, vmList) }.use { server ->
            val base = OkHttpClient.Builder()
                .dns { listOf(InetAddress.getByName("::1"), InetAddress.getByName("127.0.0.1")) }.build()
            assertEquals(200, api("http://api.example:${server.port}", base = base).fetchVms("a", "").status)
        }
    }

    @Test
    fun `a token that no header can carry fails without a request or an exception`() = runBlocking {
        LoopbackServer { response(200, vmList) }.use { server ->
            assertNull(api(server.url).fetchVms("a\nb", "").status)
            assertNull(api(server.url).refresh("r\u00e9", "gadget-000001", "", null).status)
            assertTrue(server.requests.isEmpty())
        }
    }

    @Test
    fun `the user agent is always a legal header`() {
        assertEquals("musegadget-android/1.2 (Pixel 9; Android 16)", MuseApi.userAgent("1.2", "Pixel 9", "16"))
        assertEquals("musegadget-android/1 (?? ?; Android 8)", MuseApi.userAgent("1", "\u0422\u0435 \n", "8"))
    }

    @Test
    fun `Retry-After is read as the Linux client reads it`() {
        val at = "Thu, 05 Nov 2026 09:41:00 GMT"
        val now = 1793871600L
        val values = listOf(
            "30", "0", "0000000120", "86401", "999999", "9999999", "9".repeat(5000), null, "", " ", " 7 ", "-5", "1.5", "12s", "soon",
            "\u0661\u0662", at, "Fri, 06 Nov 2026 09:41:00 GMT", "Thu, 05 Nov 2026 09:40:20 +0000",
            "Thu, 05 Nov 2026 10:40:30 +0100", "Thu, 05 Nov 2026 07:10:30 -0230", "Thursday, 05-Nov-26 09:41:00 GMT",
            "Thu Nov  5 09:41:00 2026", "05 Nov 2026 09:41:00 GMT", "Thu, 31 Feb 2026 09:41:00 GMT",
            "Thu, 05 Foo 2026 09:41:00 GMT", "Thu, 05 Nov 2026 25:41:00 GMT", "Sun, 06 Nov 1994 08:49:37 GMT",
        )
        val items = values.map { listOf(it, null, now) } + values.map { listOf(it, "Thu, 05 Nov 2026 09:40:30 GMT", 1L) } +
            listOf(listOf(at, "garbage", now), listOf(at, null, 1000L), listOf(at, "garbage", 1000L))
        val expected = PythonApi.ask("retry_after" to items)["retry_after"] as List<*>
        items.forEachIndexed { i, (value, date, clock) ->
            assertEquals("${value.toString().take(40)} / $date", expected[i], RetryAfter.seconds(value as String?, date as String?, clock as Long))
        }
        assertTrue(expected.count { it != null } > 20)
    }

    @Test
    fun `blank tokens are no answer`() = runBlocking {
        for ((access, refresh) in listOf(" " to "r", "a" to " ", "" to "r")) {
            val body = Json.write(mapOf("access_token" to access, "refresh_token" to refresh))
            LoopbackServer { response(200, body) }.use { server ->
                val answer = api(server.url).refresh("r", "gadget-000001", "", null)
                assertNull(answer.tokens)
                assertEquals(RefreshAnswer.NO_ANSWER, answer.status)
            }
        }
    }
}
