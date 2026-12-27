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
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/** Draws the lamp: its light, or the picture it shows. */
class LampView(context: Context, attributes: AttributeSet?) : View(context, attributes) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private val place = RectF()

    var lamp: LampState = LampState()
        set(value) {
            field = value
            contentDescription = value.text(context)
            invalidate()
        }

    override fun onDraw(canvas: Canvas) {
        val centerX = width / 2f
        val centerY = height / 2f
        val picture = lamp.picture
        if (picture != null) {
            val scale = minOf(width / picture.width.toFloat(), height / picture.height.toFloat())
            val halfWidth = picture.width * scale / 2
            val halfHeight = picture.height * scale / 2
            place.set(centerX - halfWidth, centerY - halfHeight, centerX + halfWidth, centerY + halfHeight)
            paint.alpha = 255
            canvas.drawBitmap(picture, null, place, paint)
            return
        }
        val stroke = 3 * resources.displayMetrics.density
        val radius = minOf(width, height) / 2f * 0.8f - stroke
        if (lamp.on) {
            paint.style = Paint.Style.FILL
            paint.color = lamp.color.argb
            // At 1 % it can still be told from a lamp that is off.
            paint.alpha = 40 + 215 * lamp.brightness / 100
            canvas.drawCircle(centerX, centerY, radius, paint)
        }
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = stroke
        paint.color = context.getColor(R.color.text_quiet)
        canvas.drawCircle(centerX, centerY, radius, paint)
    }
}
