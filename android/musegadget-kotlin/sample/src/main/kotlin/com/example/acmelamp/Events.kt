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

package com.example.acmelamp

import android.util.Log
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * What happened, with the time, for the screen and for `adb logcat -s AcmeLamp`. Nothing of an owner's goes in here: no
 * parameter of a command, no path, no name. A state that lasted only a moment can be missing.
 */
class Events {
    private val current = MutableStateFlow(emptyList<String>())

    /** The newest first. */
    val lines: StateFlow<List<String>> = current.asStateFlow()

    fun add(what: String) {
        Log.i("AcmeLamp", what)
        val line = "${LocalTime.now().format(TIME)}  $what"
        current.update { (listOf(line) + it).take(MAX_LINES) }
    }

    private companion object {
        const val MAX_LINES = 200
        val TIME: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss.SSS")
    }
}
