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

import android.os.Bundle
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import com.musegadgets.gadget.SdkTokenState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** Here the maker of the lamp types or pastes their own SDK token, once. It is shown and logged nowhere. */
class TokenActivity : Screen() {
    private val field get() = findViewById<EditText>(R.id.token)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        show(R.layout.activity_token)
        // In memory only. The field itself is not saved, because Android would write its text to the disk.
        @Suppress("DEPRECATION") // Its replacement, ViewModel, is in AndroidX.
        (lastNonConfigurationInstance as? CharSequence)?.let(field::setText)
        field.setOnEditorActionListener { _, action, _ ->
            if (action == EditorInfo.IME_ACTION_DONE) save()
            // Android then hides the keyboard, which would cover the answer.
            false
        }
        findViewById<Button>(R.id.save).setOnClickListener { save() }
        findViewById<Button>(R.id.back).setOnClickListener { finish() }
    }

    @Deprecated("Its replacement, ViewModel, is in AndroidX")
    override fun onRetainNonConfigurationInstance(): Any = field.text

    override fun CoroutineScope.update() {
        launch { app.gadget.sdkToken.state.collect { setText(R.id.saved, text(it)) } }
    }

    private fun text(token: SdkTokenState): String? = when (token) {
        SdkTokenState.Unknown -> null
        SdkTokenState.Missing -> getString(R.string.token_none)
        is SdkTokenState.Present -> getString(R.string.token_saved, token.fingerprint)
    }

    private fun save() {
        val saving = try {
            app.gadget.sdkToken.set(field.text.toString())
        } catch (_: IllegalArgumentException) {
            return setText(R.id.result, getString(R.string.token_wrong))
        }
        app.scope.launch {
            val saved = saving.await()
            app.events.add(if (saved) "SDK token saved" else "SDK token not saved")
            setText(R.id.result, getString(if (saved) R.string.token_done else R.string.token_failed))
            if (saved) field.text.clear()
        }
    }
}
