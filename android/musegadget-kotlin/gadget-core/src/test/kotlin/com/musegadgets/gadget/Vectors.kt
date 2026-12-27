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

/** The files tools/vectors.py makes, and those of the Linux client. All are resources, which a device has too. */
internal object Vectors {
    fun own(name: String): Map<String, Any?> = read("/vectors/$name")

    fun linux(name: String): Map<String, Any?> = read("/$name")

    private fun read(path: String) = Json.parseObject(checkNotNull(javaClass.getResource(path)) { path }.readText())
}

internal fun Map<String, Any?>.text(key: String): String = getValue(key) as String

@Suppress("UNCHECKED_CAST")
internal fun Map<String, Any?>.objects(key: String): List<Map<String, Any?>> = getValue(key) as List<Map<String, Any?>>

internal fun Map<String, Any?>.hex(key: String): ByteArray = unhex(text(key))

internal fun unhex(text: String): ByteArray = ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

internal fun hex(data: ByteArray): String = data.joinToString("") { "%02x".format(it) }
