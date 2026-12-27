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

/** A VM that `fetch_vms` lists. Not a data class: its text must never show the token. */
internal class Vm(val url: String, val authToken: String, val name: String, val id: String, val isDefault: Boolean) {
    /** The id a session names: [id], else the first label of the host in [url]; "" if neither. Never the name. */
    val sessionId: String
        get() {
            if (id.isNotEmpty()) return id
            val label = url.substringAfter("://", "").substringBefore('.', "")
            return if (LABEL.matches(label)) label else ""
        }

    companion object {
        private val LABEL = Regex("[A-Za-z0-9-]+")

        /** The one setup named, if it is still listed, else the account's default, else the first. */
        fun choose(vms: List<Vm>, preferredId: String?): Vm? =
            vms.find { !preferredId.isNullOrEmpty() && it.sessionId == preferredId }
                ?: vms.find { it.isDefault }
                ?: vms.firstOrNull()
    }
}
