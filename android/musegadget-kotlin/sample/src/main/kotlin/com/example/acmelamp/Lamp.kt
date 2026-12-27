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

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet

/** [wireName] is what Muse calls it, and [label] what a person reads. */
enum class LampColor(val wireName: String, val label: Int, val argb: Int) {
    White("white", R.string.color_white, Color.rgb(255, 250, 240)),
    Red("red", R.string.color_red, Color.rgb(255, 82, 82)),
    Orange("orange", R.string.color_orange, Color.rgb(255, 160, 50)),
    Yellow("yellow", R.string.color_yellow, Color.rgb(255, 225, 70)),
    Green("green", R.string.color_green, Color.rgb(90, 215, 110)),
    Blue("blue", R.string.color_blue, Color.rgb(90, 150, 255)),
    Purple("purple", R.string.color_purple, Color.rgb(195, 120, 255)),
    ;

    companion object {
        val names: String = entries.joinToString { it.wireName }

        fun find(name: String): LampColor? = entries.find { it.wireName == name }
    }
}

data class LampState(
    val on: Boolean = false,
    val color: LampColor = LampColor.White,
    val brightness: Int = 100,
    val picture: Bitmap? = null,
) {
    override fun toString(): String =
        "${if (on) "on" else "off"}, ${color.wireName}, $brightness %, ${if (picture == null) "no picture" else "a picture"}"
}

/** The hardware, so to speak. Commands change it from background threads, up to four at once. */
class Lamp {
    private val current = MutableStateFlow(LampState())
    val state: StateFlow<LampState> = current.asStateFlow()

    fun set(on: Boolean, color: LampColor?, brightness: Int?): LampState = current.updateAndGet {
        LampState(on, color ?: it.color, brightness ?: it.brightness)
    }

    fun show(picture: Bitmap) = current.update { it.copy(picture = picture) }

    fun forgetPicture() = current.update { it.copy(picture = null) }
}

/** [width] and [height] are the file's. [bitmap] may be smaller. */
class Picture(val bitmap: Bitmap, val width: Int, val height: Int)

object Pictures {
    private const val MAX_SIDE = 1024

    /** Null if it is no picture. Its size is read first, because a small file can hold a picture that fills the memory. */
    fun decode(file: ByteArray): Picture? {
        val options = BitmapFactory.Options()
        options.inJustDecodeBounds = true
        BitmapFactory.decodeByteArray(file, 0, file.size, options)
        val width = options.outWidth
        val height = options.outHeight
        if (width <= 0 || height <= 0) return null
        options.inJustDecodeBounds = false
        options.inSampleSize = 1
        while (maxOf(width, height) / options.inSampleSize > MAX_SIDE) options.inSampleSize *= 2
        return BitmapFactory.decodeByteArray(file, 0, file.size, options)?.let { Picture(it, width, height) }
    }
}
