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

import android.content.Context

/**
 * What Muse reads when it asks the lamp for its guide. It is true for every such lamp: what the lamp is, what it shows,
 * and its limits, with nothing about an owner. The descriptions of the commands are elsewhere, and not repeated.
 */
val GUIDE = """
    # Acme Lamp

    A lamp that is drawn on the screen of an Android device. It is a sample app for people who build gadgets, and it
    lights nothing but its own screen.

    ## What it shows

    - A round light in one of seven colours. The brighter the lamp, the brighter the light. When it is off, only a ring
      is left.
    - Below or beside it, in words: the colour and the brightness, and whether the lamp is connected.
    - A picture in place of the light, after `lamp.show_picture`. Everyone near the lamp can see it, so ask before you
      show something private.

    ## Limits

    - The lamp keeps nothing. After a restart of the app it is off and white, and a picture is gone.
    - The app may run without its screen being on or in front. A command then works, but nobody sees what it did, and the
      lamp cannot tell you that.
    - A large picture is shown smaller. A moving one stands still.
    - It has no buttons for its light, no sensors, no sound, no microphone and no camera.

    ## If something is wrong

    The lamp connects again by itself when its network is back. Its screen says what it waits for.
""".trimIndent()

object BuildVersion {
    fun of(context: Context): String =
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "unknown"
}
