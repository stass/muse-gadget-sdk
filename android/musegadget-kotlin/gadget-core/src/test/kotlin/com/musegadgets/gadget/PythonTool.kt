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

import java.io.File
import java.io.IOException
import org.junit.Assume.assumeTrue

/** Runs the scripts of tools/ on the Linux client's own code. */
internal object PythonTool {
    private val python = System.getProperty("python")

    /** Skips the test without them, or fails it in CI. */
    fun requirePackages(vararg packages: String) {
        val problem = try {
            val check = ProcessBuilder(python, "-c", "import ${packages.joinToString()}").redirectErrorStream(true).start()
            val output = check.inputStream.bufferedReader().readText().trim()
            if (check.waitFor() == 0) return
            output.lines().last()
        } catch (error: IOException) {
            error.message
        }
        val message =
            "$python cannot run the tools ($problem). Set MUSEGADGET_PYTHON to a Python with ${packages.joinToString()}."
        check(System.getProperty("ci") != "true") { message }
        System.err.println("SKIPPED: $message")
        assumeTrue(message, false)
    }

    fun start(script: String, vararg args: String): Process {
        val builder = ProcessBuilder(python, File(System.getProperty("tools"), script).path, *args)
            .redirectError(ProcessBuilder.Redirect.INHERIT)
        builder.environment()["PYTHONPATH"] = System.getProperty("linuxSource")
        builder.environment()["PYTHONDONTWRITEBYTECODE"] = "1"
        return builder.start()
    }
}
