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
import android.content.Intent
import android.os.Bundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** Asks once more before the lamp forgets its owner, or everything. */
class ForgetActivity : PageScreen() {
    private val everything get() = intent.getBooleanExtra(EVERYTHING, false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) app.dismissForgetting()
    }

    override fun CoroutineScope.update() {
        launch { app.forgetting.collect { if (it == Forgetting.Done) finish() else show(page(it)) } }
    }

    internal fun page(state: Forgetting): Page {
        val question = getString(if (everything) R.string.reset_text else R.string.unpair_text)
        // The harmless one comes first: that is where a remote's focus is.
        val choices = listOf(
            Choice(R.string.cancel, ::finish),
            Choice(if (everything) R.string.reset_now else R.string.unpair_now) { app.forget(everything) },
        )
        return Page(
            getString(if (everything) R.string.reset_title else R.string.unpair_title),
            when (state) {
                Forgetting.Idle -> question
                Forgetting.Working, Forgetting.Done -> getString(R.string.forgetting_text)
                Forgetting.Failed -> getString(R.string.forgetting_failed_text) + "\n\n" + question
            },
            choices = if (state == Forgetting.Working || state == Forgetting.Done) emptyList() else choices,
        )
    }

    companion object {
        private const val EVERYTHING = "everything"

        fun unpair(context: Context): Intent = Intent(context, ForgetActivity::class.java)

        fun reset(context: Context): Intent = unpair(context).putExtra(EVERYTHING, true)
    }
}
