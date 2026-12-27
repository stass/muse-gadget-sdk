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

/**
 * What the gadget is. Everything but [dataNotice] is sent to Muse. Name the arguments: a later version may add some.
 *
 * @property modelId names the hardware, not the build: 1 to 64 lowercase letters, digits and hyphens, with a prefix of
 * your own. Ids that start with `muse-` or `esp-link` are reserved.
 * @property modelName the hardware's name as people know it: 1 to 128 printable ASCII characters without `"` and `\`.
 * @property displayName this one gadget's name.
 * @property version the version of the gadget's software.
 * @property dataNotice what the gadget does with its owner's data. The app must show it before pairing.
 * @property guide how to use the gadget, in Markdown, for Muse to read: 1 to 4096 bytes of UTF-8, or null for none.
 * @param embeddedSdkToken an SDK token built into the app, for a gadget you build for yourself; null for none, which is
 * the default and right for every app that others can download: anyone can read a token out of an app. Take it from a
 * build property that is not in your repository. A token given to [MuseGadget.sdkToken] counts before it.
 *
 * The Gadget SDK Terms (https://gadgets.muse.ai/sdk-terms) limit what a token may be built into: at most 50 devices that
 * you make available to others, and never one that is sold, or offered publicly or through an app store. The SDK cannot
 * check that for you.
 * @throws IllegalArgumentException if one of them is not as described, or has half a surrogate pair.
 */
public class GadgetConfig(
    public val modelId: String,
    public val modelName: String,
    public val displayName: String,
    public val version: String,
    public val dataNotice: String,
    public val guide: String? = null,
    embeddedSdkToken: String? = null,
) {
    // Not public: what an app can read it can log.
    internal val embeddedSdkToken: String? = embeddedSdkToken?.let(SdkToken::requireValid)

    init {
        require(MODEL_ID.matches(modelId)) { "modelId must be 1 to 64 lowercase letters, digits and hyphens" }
        require(RESERVED_MODEL_IDS.none(modelId::startsWith)) { "modelId starts with a reserved prefix" }
        require(MODEL_NAME.matches(modelName)) {
            "modelName must be 1 to 128 printable ASCII characters, without \" or \\"
        }
        require(displayName.isNotBlank()) { "displayName is blank" }
        require(version.isNotBlank()) { "version is blank" }
        require(dataNotice.isNotBlank()) { "dataNotice is blank" }
        for (text in listOfNotNull(displayName, version, dataNotice, guide)) {
            require(Json.isWritable(text)) { "displayName, version, dataNotice or guide has half a surrogate pair" }
        }
        if (guide != null) {
            val size = guide.toByteArray().size
            require(size in 1..MAX_GUIDE_BYTES) { "guide is $size bytes; it must be 1 to $MAX_GUIDE_BYTES" }
        }
    }

    private companion object {
        const val MAX_GUIDE_BYTES = 4096
        val MODEL_ID = Regex("[a-z0-9-]{1,64}")
        val RESERVED_MODEL_IDS = listOf("muse-", "esp-link")
        val MODEL_NAME = Regex("""[ !#-\[\]-~]{1,128}""")
    }
}
