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
import java.nio.charset.CharacterCodingException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okio.BufferedSink

/** Not a data class, like the answers below: its text must never show a token. */
internal class TokenPair(val accessToken: String, val refreshToken: String)

/** [status] is null if there was no usable answer. A 401 means the device token was refused. */
internal class FetchAnswer(val vms: List<Vm>, val status: Int?)

/** [status] is null if there was no answer. It says nothing about the device token. */
internal class WakeAnswer(val status: Int?, val retryAfterSeconds: Long? = null)

/** [status] is null if the request certainly never reached the API whole, and [NO_ANSWER] if it may have. */
internal class RefreshAnswer(val tokens: TokenPair?, val status: Int?) {
    /**
     * Without [tokens]: whether the server may have rotated the pair all the same. A redirect, a 4xx and a 503 (the API
     * says it did not use the token) cannot have; any other 5xx can, being a gateway's or a failure afterwards.
     */
    val mayHaveRotated: Boolean get() = status != null && (status == NO_ANSWER || (status >= 500 && status != 503))

    companion object {
        const val NO_ANSWER = 0
    }
}

internal fun interface TokenRefresher {
    /** Sends one request, never repeated. [deviceId] is the pairing's node id. */
    suspend fun refresh(refreshToken: String, deviceId: String, apiUrlV2: String, sdkToken: String?): RefreshAnswer
}

/**
 * The Muse device API. Every request carries a token, so it goes only to a server in [allowed], and follows a redirect
 * only within that server's origin. No function throws for the network or for what a server answers.
 *
 * [base] brings the TLS trust, normally [SystemTrust.client].
 */
internal class MuseApi(
    private val userAgent: String,
    base: OkHttpClient,
    private val allowed: Set<String> = ServerHosts.API_URLS,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    fetchTimeoutMillis: Long = 15_000,
    wakeTimeoutMillis: Long = 10_000,
    /** The most one request may take in all, however slowly the server sends. */
    private val totalTimeoutMillis: Long = 60_000,
    private val wallSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    private val log: (String) -> Unit = {},
) : TokenRefresher {
    private val origins = allowed.map { it.toHttpUrl() }
    private val client = clientFor(base, fetchTimeoutMillis)
    private val wakeClient = clientFor(base, wakeTimeoutMillis)

    private fun clientFor(base: OkHttpClient, timeoutMillis: Long) = base.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .protocols(listOf(Protocol.HTTP_1_1))
        .connectTimeout(timeoutMillis, TimeUnit.MILLISECONDS)
        .readTimeout(timeoutMillis, TimeUnit.MILLISECONDS)
        .writeTimeout(timeoutMillis, TimeUnit.MILLISECONDS)
        .callTimeout(totalTimeoutMillis, TimeUnit.MILLISECONDS)
        .addNetworkInterceptor { chain ->
            val response = chain.proceed(chain.request())
            // OkHttp repeats a GET by itself after a 503 with "Retry-After: 0". It does not repeat a one-shot body.
            if (chain.request().method != "GET") response
            else response.newBuilder().removeHeader("Retry-After").build()
        }
        .build()

    /** The VMs leased to the device. */
    suspend fun fetchVms(accessToken: String, apiUrlV2: String): FetchAnswer {
        val reply = send("VM fetch", client, apiUrlV2, "/fetch_vms", readsBody = true) {
            header("Authorization", "Bearer $accessToken")
            header("X-API-Version", "1.0.0")
        }
        if (reply.body == null) return FetchAnswer(emptyList(), reply.status)
        val data = parse(reply.body) ?: return FetchAnswer(emptyList(), null).also { log("VM fetch: not JSON") }
        val answer = data.value as? Map<*, *>
        val listed = answer?.get("vm_list") as? List<*>
        if (listed == null || isTrue(answer["error_title"]) || isTrue(answer["backend_error_code"])) {
            log("VM fetch: an error, or no VM list")
            return FetchAnswer(emptyList(), reply.status)
        }
        val vms = listed.mapNotNull { (it as? Map<*, *>)?.let(::vm) }
        log("VM fetch: ${vms.size} VMs")
        return FetchAnswer(vms, reply.status)
    }

    /** Asks for a suspended VM to be started. A 200 also answers for one that is up. */
    suspend fun wake(accessToken: String, vmId: String, apiUrlV2: String): WakeAnswer {
        val body = Json.write(linkedMapOf("vm_id" to vmId))
        val reply = send("VM wake", wakeClient, apiUrlV2, "/vm/wake", body) {
            header("Authorization", "Bearer $accessToken")
            header("X-API-Version", "1.0.0")
        }
        if (reply.status == RefreshAnswer.NO_ANSWER) return WakeAnswer(null)
        if (reply.status != 429 && reply.status != 503) return WakeAnswer(reply.status)
        return WakeAnswer(reply.status, RetryAfter.seconds(reply.retryAfter, reply.date, wallSeconds()))
    }

    /**
     * The access token is never presented here: the server can take it and answer with tokens that every endpoint then
     * refuses, which would replace working ones.
     */
    override suspend fun refresh(
        refreshToken: String, deviceId: String, apiUrlV2: String, sdkToken: String?,
    ): RefreshAnswer {
        val body = linkedMapOf("device_id" to deviceId)
        if (!sdkToken.isNullOrEmpty()) body["sdk_token"] = sdkToken
        val json = Json.write(body)
        val reply = send("token refresh", client, apiUrlV2, "/device_token/refresh", json, readsBody = true) {
            // Some apps hand over tokens that already have the prefix. The server refuses it doubled.
            header("Authorization", "Bearer hatch_refresh:" + refreshToken.substringAfterLast(':'))
        }
        if (reply.body == null) return RefreshAnswer(null, reply.status)
        val data = parse(reply.body)?.value as? Map<*, *>
        val pair = data?.get("payload") as? Map<*, *> ?: data
        val access = pair?.get("access_token") as? String
        val refresh = pair?.get("refresh_token") as? String
        if (access.isNullOrBlank() || refresh.isNullOrBlank()) {
            log("token refresh: no tokens in the answer")
            return RefreshAnswer(null, RefreshAnswer.NO_ANSWER)
        }
        return RefreshAnswer(TokenPair(access, refresh), reply.status)
    }

    /** [body] is there only if it was asked for and the status is a success. */
    private class Reply(
        val status: Int?, val body: ByteArray? = null, val location: String? = null,
        val retryAfter: String? = null, val date: String? = null,
    )

    /** Status null: the request never went whole; [RefreshAnswer.NO_ANSWER]: a POST may have, and has no answer. */
    private suspend fun send(
        what: String, client: OkHttpClient, apiUrlV2: String, path: String, json: String? = null,
        readsBody: Boolean = false, headers: Request.Builder.() -> Unit,
    ): Reply {
        if (apiUrlV2.isNotEmpty() && apiUrlV2 !in allowed) log("saved Muse API server not allowed; using the default")
        val root = if (apiUrlV2 in allowed) apiUrlV2 else allowed.first()
        var url = (root.trimEnd('/') + path).toHttpUrl()
        var followed = 0
        while (true) {
            // The same parsed URL is checked and sent to.
            check(origins.any { isSameOrigin(it, url) }) { "not a Muse API server" }
            val body = json?.let { OneShotBody(it.toByteArray()) }
            val reply = try {
                val request = Request.Builder().url(url).apply(headers)
                    .header("User-Agent", userAgent)
                    .header("Accept-Encoding", "identity")
                    // A connection kept open could be dead by the next request, and a POST is not sent twice.
                    .header("Connection", "close")
                if (body != null) request.header("Content-Type", "application/json").post(body)
                exchange(client, request.build(), readsBody)
            } catch (error: Exception) {
                currentCoroutineContext().ensureActive()
                log("$what failed: ${error.javaClass.simpleName}")
                return Reply(if (body?.started == true) RefreshAnswer.NO_ANSWER else null)
            }
            if (reply.status in 200..299) return reply
            log("$what: HTTP ${reply.status}")
            val next = reply.location?.let { redirect(url, it, checkNotNull(reply.status), isGet = json == null) }
            if (next == null) return reply
            if (++followed > MAX_REDIRECTS) return reply.also { log("$what: too many redirects") }
            url = next
        }
    }

    private suspend fun exchange(client: OkHttpClient, request: Request, readsBody: Boolean): Reply {
        val call = client.newCall(request)
        return suspendCancellableCoroutine { continuation ->
            continuation.invokeOnCancellation { call.cancel() }
            // Not Call.enqueue: it throws what is not an IOException on a thread of its own, which ends an Android app.
            io.asExecutor().execute {
                continuation.resumeWith(runCatching { call.execute().use { read(it, readsBody) } })
            }
        }
    }

    private fun read(response: Response, readsBody: Boolean) = Reply(
        status = response.code,
        body = if (readsBody && response.isSuccessful) readLimited(response) else null,
        location = response.header("Location"),
        retryAfter = response.header("Retry-After"),
        date = response.header("Date"),
    )

    private fun readLimited(response: Response): ByteArray {
        val source = response.body.source()
        if (source.request(MAX_BODY_BYTES + 1L)) throw IOException("response too large")
        return source.readByteArray()
    }

    /** Tells whether any of it may have been sent, and keeps OkHttp from sending it twice. */
    private class OneShotBody(private val bytes: ByteArray) : RequestBody() {
        @Volatile
        var started = false
            private set

        override fun contentType(): MediaType? = null

        override fun contentLength(): Long = bytes.size.toLong()

        override fun isOneShot(): Boolean = true

        override fun writeTo(sink: BufferedSink) {
            started = true
            sink.write(bytes)
        }
    }

    private class Parsed(val value: Any?)

    private fun parse(body: ByteArray): Parsed? = try {
        Parsed(Json.parse(decodeUtf8(body)))
    } catch (_: CharacterCodingException) {
        null
    } catch (_: JsonException) {
        null
    }

    private fun vm(entry: Map<*, *>): Vm? {
        val url = filled(entry["vm_ws_url"]) ?: filled(entry["vm_url"]) ?: return null
        val token = filled(entry["vm_auth_token"]) ?: return null
        return Vm(url, token, filled(entry["vm_name"]) ?: "", filled(entry["vm_id"]) ?: "", isTrue(entry["default"]))
    }

    private fun filled(value: Any?): String? = (value as? String)?.takeIf { it.isNotEmpty() }

    companion object {
        const val MAX_REDIRECTS = 5
        const val MAX_BODY_BYTES = 1024 * 1024

        /** Header values take printable ASCII only, and a device's model can be any text. */
        fun userAgent(version: String, deviceModel: String, androidRelease: String): String =
            "musegadget-android/$version ($deviceModel; Android $androidRelease)"
                .map { if (it in ' '..'~') it else '?' }.joinToString("")

        /**
         * Where a redirect may be followed to, or null. [location] is resolved by the parser whose result is then sent
         * to, so there is no second reading of it that could name another host.
         */
        fun redirect(from: HttpUrl, location: String, status: Int, isGet: Boolean): HttpUrl? {
            val mayRepeat = status == 307 || status == 308 || (isGet && status in 301..303)
            return if (mayRepeat) from.resolve(location)?.takeIf { isSameOrigin(from, it) } else null
        }

        /** A target with a user name is refused, whatever its host. */
        private fun isSameOrigin(url: HttpUrl, target: HttpUrl) =
            url.scheme == target.scheme && url.host == target.host && url.port == target.port &&
                target.username.isEmpty() && target.password.isEmpty()

        /** As Python's `bool()`, by which the Linux client reads these fields. */
        private fun isTrue(value: Any?): Boolean = when (value) {
            null, false, "" -> false
            is Number -> value.toDouble() != 0.0
            is Collection<*> -> value.isNotEmpty()
            is Map<*, *> -> value.isNotEmpty()
            else -> true
        }
    }
}
