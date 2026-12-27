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

// gadget-android: what an app depends on. gadget-core is compiled in from its sources, not as a dependency: there is
// one library to ship, and what is internal to the core stays internal and is still in reach here.

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.musegadgets.gadget"
    compileSdk = 36

    defaultConfig {
        minSdk = 27
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    sourceSets["main"].kotlin.srcDir("../gadget-core/src/main/kotlin")
    sourceSets["androidTest"].resources.srcDirs("../gadget-core/src/test/resources", "../../../linux/tests/vectors")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Or the test APK targets minSdk, and Android spares it every later rule.
    testOptions { targetSdk = 36 }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // New versions are taken on purpose, with their checksums.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

/**
 * The core's tests of what runs on the device's own cryptography, with their names spelled for a device: before Android
 * 11 a method's name has no spaces or punctuation.
 */
abstract class CoreTestsForDevice : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val sources: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun rename() {
        val target = outputDirectory.get().asFile
        target.deleteRecursively()
        target.mkdirs()
        for (source in sources) {
            val renamed = Regex("fun `([^`]+)`").replace(source.readText()) { test ->
                "fun " + test.groupValues[1].replace(Regex("[^A-Za-z0-9]"), "_")
            }
            target.resolve(source.name).writeText(renamed)
        }
    }
}

val coreTestsForDevice = tasks.register<CoreTestsForDevice>("coreTestsForDevice") {
    val tests = listOf(
        "Base64Url", "BleFraming", "ControlStream", "Hkdf", "Json", "NoiseFrames", "NoiseTransport", "NoiseXx",
        "Pairing", "X25519",
    ).map { "${it}Test" }
    val used = listOf("ApiHarness", "FakeRadio", "NoiseXxResponder", "SetupHarness", "Vectors", "VmLink")
    sources.from((tests + used).map { "../gadget-core/src/test/kotlin/com/musegadgets/gadget/$it.kt" })
}

androidComponents.onVariants { variant ->
    // As Kotlin sources they are not compiled by the Kotlin plugin, and as Java ones they are.
    variant.androidTest?.sources?.java
        ?.addGeneratedSourceDirectory(coreTestsForDevice, CoreTestsForDevice::outputDirectory)
}

dependencies {
    // Those of gadget-core.
    api(libs.coroutines.core)
    implementation(libs.bcprov)
    implementation(libs.okhttp)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
}
