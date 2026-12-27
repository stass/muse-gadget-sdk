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

// The sample app: a lamp on the screen. It is the example of README.md, and must not be given to others with a token in it.

import com.android.build.api.artifact.SingleArtifact
import java.util.zip.ZipFile
import javax.xml.parsers.DocumentBuilderFactory

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.example.acmelamp"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.acmelamp"
        minSdk = 27
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // New versions are taken on purpose, with their checksums.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(project(":gadget-android"))
    // For Dispatchers.Main.
    implementation(libs.coroutines.android)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
}

/**
 * Looks into the built APK for the entry points that are for adb. The debug build must have them, or this check would
 * find nothing in the release build either.
 */
abstract class CheckEntryPoints : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val apk: DirectoryProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val manifest: RegularFileProperty

    @get:Input
    abstract val forAdb: Property<Boolean>

    @TaskAction
    fun check() {
        val receiver = "DebugReceiver"
        val file = apk.get().asFile.walk().single { it.extension == "apk" }
        val holders = ZipFile(file).use { zip ->
            zip.entries().asSequence().filter { entry ->
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                // Binary XML may have two bytes for each character.
                receiver in String(bytes, Charsets.ISO_8859_1).replace("\u0000", "")
            }.map { if (it.name.endsWith(".dex")) "code" else it.name }.toSet()
        }
        val expected = if (forAdb.get()) setOf("code", "AndroidManifest.xml") else emptySet()
        check(holders == expected) { "$receiver is in $holders of ${file.name}, and should be in $expected" }

        val document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(manifest.get().asFile)
        val exported = listOf("activity", "activity-alias", "service", "receiver", "provider").flatMap { kind ->
            val nodes = document.getElementsByTagName(kind)
            (0 until nodes.length).map { nodes.item(it).attributes }
                .filter { it.getNamedItem("android:exported")?.nodeValue == "true" }
                .map { it.getNamedItem("android:name").nodeValue.substringAfterLast('.') }
        }.toSet()
        val open = if (forAdb.get()) setOf("MainActivity", receiver) else setOf("MainActivity")
        check(exported == open) { "other apps can reach $exported of ${file.name}, and should reach $open" }
    }
}

val checkEntryPoints = tasks.register("checkEntryPoints") {
    group = "verification"
    description = "Checks that only the debug build has the entry points for adb."
}
androidComponents.onVariants { variant ->
    val name = variant.name.replaceFirstChar(Char::uppercase)
    val check = tasks.register<CheckEntryPoints>("check${name}EntryPoints") {
        apk.set(variant.artifacts.get(SingleArtifact.APK))
        manifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
        forAdb.set(variant.buildType == "debug")
    }
    checkEntryPoints.configure { dependsOn(check) }
}
tasks.named("check") { dependsOn(checkEntryPoints) }
