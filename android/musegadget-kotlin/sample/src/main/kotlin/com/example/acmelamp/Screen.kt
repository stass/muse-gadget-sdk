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

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.TextView
import com.musegadgets.gadget.MuseGadgetService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** What the sample's activities share. An app with AndroidX has `lifecycleScope` and `repeatOnLifecycle` for it. */
abstract class Screen : Activity() {
    protected val app: LampApp get() = application as LampApp
    private var shown: CoroutineScope? = null

    /** Launch here what keeps the screen up to date. It ends when the screen is no longer visible. */
    protected abstract fun CoroutineScope.update()

    /** Sets the layout, and keeps it clear of the system's bars, the camera's cutout and the keyboard. */
    protected fun show(layout: Int) {
        setContentView(layout)
        val root = findViewById<View>(R.id.screen)
        // A scroll view makes itself focusable, whatever the layout says. A remote then starts on it, and nobody sees where.
        (findViewById<View>(R.id.scroll) ?: root).isFocusable = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Not on a scroll view itself: it brings the focused field into view when its size changes, not its padding.
            findViewById<View>(android.R.id.content).setOnApplyWindowInsetsListener { view, insets ->
                val taken = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime(),
                )
                view.setPadding(taken.left, taken.top, taken.right, taken.bottom)
                WindowInsets.CONSUMED
            }
        }
    }

    override fun onStart() {
        super.onStart()
        shown = MainScope().also { scope ->
            // Only from here may the service be started, since Android 12: while a person sees the app.
            scope.launch { app.gadget.state.collect { if (it.isPaired) MuseGadgetService.start(this@Screen) } }
            scope.update()
        }
    }

    override fun onStop() {
        shown?.cancel()
        super.onStop()
    }
}

/** A button, and what it does. */
class Choice(val label: Int, val action: () -> Unit)

/** What a [PageScreen] shows. [large] is a short text to be read from afar. */
class Page(val title: String, val text: String, val large: String? = null, val choices: List<Choice> = emptyList())

/** A screen with a title, a text and up to two buttons. */
abstract class PageScreen : Screen() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        show(R.layout.activity_page)
    }

    internal fun show(page: Page) {
        setText(R.id.title, page.title)
        setText(R.id.text, page.text)
        setText(R.id.large, page.large)
        showChoices(page.choices, listOf(R.id.first, R.id.second))
    }
}

/** An empty view takes no room. */
internal fun Activity.setText(id: Int, text: String?) {
    val view = findViewById<TextView>(id)
    // A screen reader reads a text again that is set again.
    if (view.text.toString() != text.orEmpty()) view.text = text
    view.visibility = if (text.isNullOrEmpty()) View.GONE else View.VISIBLE
}

internal fun Activity.showChoices(choices: List<Choice>, buttons: List<Int>) {
    require(choices.size <= buttons.size)
    buttons.forEachIndexed { index, id ->
        val button = findViewById<Button>(id)
        val choice = choices.getOrNull(index)
        if (choice != null) {
            button.setText(choice.label)
            button.setOnClickListener { choice.action() }
        }
        button.visibility = if (choice == null) View.GONE else View.VISIBLE
    }
}
