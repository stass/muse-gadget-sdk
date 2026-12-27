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

import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemTrustTest {
    @Test
    fun `the roots the Linux client calls compromised are left out, and no other`() {
        val pem = checkNotNull(javaClass.getResourceAsStream("/vectors/roots.pem"))
        val public = CertificateFactory.getInstance("X.509").generateCertificates(pem).map { it as X509Certificate }
        val roots = public + SystemTrust.platformRoots()
        val expected = PythonApi.ask("compromised" to roots.map { Base64.getEncoder().encodeToString(it.encoded) })
        assertEquals(expected["compromised"], roots.map(SystemTrust::isCompromised))
        assertEquals(listOf(true, true, false), public.map(SystemTrust::isCompromised))

        val trusted = checkNotNull(SystemTrust.client(roots).x509TrustManager).acceptedIssuers.toSet()
        assertEquals(roots.filterNot(SystemTrust::isCompromised).toSet(), trusted)
        assertTrue(trusted.size > 50)
    }

    private val listed = HeldCertificate.Builder().certificateAuthority(0).build()
    private val unlisted = HeldCertificate.Builder().certificateAuthority(0).build()

    /** The status of a request to a loopback server with this certificate, and what the client logged. */
    private fun fetch(root: HeldCertificate, host: String): Pair<Int?, List<String>> = runBlocking {
        val leaf = HeldCertificate.Builder().signedBy(root).addSubjectAlternativeName(host).build()
        val tls = HandshakeCertificates.Builder().heldCertificate(leaf).build().sslContext()
        val logged = CopyOnWriteArrayList<String>()
        LoopbackServer(tls) { LoopbackServer.response(200, """{"vm_list": []}""") }.use { server ->
            val base = SystemTrust.client(listOf(listed.certificate))
            val api = MuseApi("agent", base, allowed = setOf(server.url), log = { logged += it })
            val status = api.fetchVms("synthetic-a0", "").status
            assertEquals("the token goes only to a server that is trusted", if (status == null) 0 else 1, server.requests.size)
            status to logged
        }
    }

    @Test
    fun `a server connects with a listed root and its own name only`() {
        assertEquals(200, fetch(listed, "127.0.0.1").first)
        assertEquals(null to listOf("VM fetch failed: SSLHandshakeException"), fetch(unlisted, "127.0.0.1"))
        assertEquals(null to listOf("VM fetch failed: SSLPeerUnverifiedException"), fetch(listed, "localhost"))
    }

    @Test
    fun `a root that the user added is left out`() {
        val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        store.setCertificateEntry("system:5ed36f99.0", listed.certificate)
        store.setCertificateEntry("user:5ed36f99.0", unlisted.certificate)
        assertEquals(listOf(listed.certificate), SystemTrust.systemRoots(store))
    }
}
