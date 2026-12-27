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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemTrustOnDeviceTest {
    @Test
    fun theDevicesOwnRootsAreTrustedWithoutTheCompromisedOnes() {
        val android = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val system = android.aliases().toList().filter { it.startsWith("system:") }.map(android::getCertificate)
        val roots = SystemTrust.platformRoots()
        assertEquals(system.toSet(), roots.toSet())
        assertTrue(roots.size > 50)

        // Two are compromised. A device may have them among its own or not.
        val pem = checkNotNull(javaClass.getResourceAsStream("/vectors/roots.pem"))
        val public = CertificateFactory.getInstance("X.509").generateCertificates(pem).map { it as X509Certificate }
        assertEquals(listOf(true, true, false), public.map(SystemTrust::isCompromised))
        val trusted = checkNotNull(SystemTrust.client(roots + public).x509TrustManager).acceptedIssuers.toSet()
        assertEquals((roots + public[2]).toSet() - public.take(2).toSet(), trusted)
        assertEquals(trusted - public[2], SystemTrust.client().x509TrustManager!!.acceptedIssuers.toSet() - public[2])
    }
}
