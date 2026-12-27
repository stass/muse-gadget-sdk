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

// gadget-core: the protocol, with no Android types, so that it can be tested on a plain JVM.

plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
}

group = "com.musegadgets"

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8)
        // Only the Java 8 class library is visible: later JDK classes and methods are missing on older Android.
        freeCompilerArgs.add("-Xjdk-release=1.8")
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(libs.coroutines.core)
    // For X25519 only, which Android has from API 31. Its JCA provider is not used.
    implementation(libs.bcprov)
    // Android has no WebSocket client of its own.
    implementation(libs.okhttp)
    testImplementation(libs.junit)
    // Makes certificates for the TLS tests.
    testImplementation(libs.okhttp.tls)
    testImplementation(libs.coroutines.test)
}

// The vectors of the Linux client are read where they are, so there is no copy to fall behind.
sourceSets.test { resources.srcDir("../../../linux/tests/vectors") }

val vmSelectVectors = rootDir.resolve("../../protocols/test-vectors/vm-select-v1.json")

tasks.test {
    inputs.file(vmSelectVectors).withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("vmSelectVectors", vmSelectVectors.path)
    testLogging { events("passed", "failed", "skipped", "standard_error") }

    // The Python phone needs the cryptography package, and the Python VM websockets too. Without them their tests are
    // skipped, but fail in CI.
    val linuxSource = rootDir.resolve("../../linux/src")
    val tools = listOf("phone.py", "vm.py", "api.py").map { rootDir.resolve("tools/$it") }
    inputs.files(fileTree(linuxSource) { include("**/*.py") }, tools)
        .withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("linuxSource", linuxSource.path)
    systemProperty("tools", rootDir.resolve("tools").path)
    systemProperty("python", providers.environmentVariable("MUSEGADGET_PYTHON").getOrElse("python3"))
    systemProperty("ci", providers.environmentVariable("CI").getOrElse("false"))
}
