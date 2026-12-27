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
import java.security.KeyStoreException
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.OkHttpClient

/**
 * The platform's own root certificates, without the ones whose keys are compromised. Certificates that a user added to
 * an Android device are not trusted.
 */
internal object SystemTrust {
    /**
     * SHA-256 of the certificate and of its SubjectPublicKeyInfo, which also finds a reissue of the same root. From the
     * Linux client's tls.py, which says why: emSign ECC Root CA - G3, and Comodo AAA Services root.
     */
    private val COMPROMISED = setOf(
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
        "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
        "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4",
        "bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
    )

    /** A client for every HTTPS and WSS connection. Reads all roots, so make it once and off the main thread. */
    fun client(): OkHttpClient = client(platformRoots())

    fun client(roots: List<X509Certificate>): OkHttpClient {
        val store = KeyStore.getInstance(KeyStore.getDefaultType())
        store.load(null, null)
        roots.filterNot(::isCompromised).forEachIndexed { i, root -> store.setCertificateEntry("root$i", root) }
        val trust = trustManager(store)
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(trust), null)
        return OkHttpClient.Builder().sslSocketFactory(context.socketFactory, trust).build()
    }

    fun isCompromised(root: X509Certificate): Boolean =
        sha256(root.encoded) in COMPROMISED || sha256(root.publicKey.encoded) in COMPROMISED

    fun platformRoots(): List<X509Certificate> {
        val android = try {
            KeyStore.getInstance("AndroidCAStore")
        } catch (_: KeyStoreException) {
            return trustManager(null).acceptedIssuers.toList()
        }
        android.load(null, null)
        return systemRoots(android)
    }

    /** From a store with the aliases of Android's "AndroidCAStore", where a user's own start with "user:". */
    fun systemRoots(store: KeyStore): List<X509Certificate> =
        store.aliases().toList().filter { it.startsWith("system:") }
            .mapNotNull { store.getCertificate(it) as? X509Certificate }

    private fun trustManager(store: KeyStore?): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(store)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    private fun sha256(bytes: ByteArray) = lowerHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}
