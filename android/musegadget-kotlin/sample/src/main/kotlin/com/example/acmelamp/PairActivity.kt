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

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowManager
import com.musegadgets.gadget.PairingClosedReason
import com.musegadgets.gadget.PairingFailure
import com.musegadgets.gadget.PairingProblem
import com.musegadgets.gadget.PairingWindowState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/** From the data notice to the paired gadget: first tell the person, then ask for permissions, then open the window. */
class PairActivity : PageScreen() {
    /** Whether the person has read the notice and wants to go on. */
    private var agreed = false

    /** Whether the person has refused a permission for good: Android will not ask again. */
    private var refused = false

    private val handler = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) app.dismissPairing()
        agreed = savedInstanceState?.getBoolean(AGREED) ?: false
        refused = savedInstanceState?.getBoolean(REFUSED) ?: false
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(AGREED, agreed)
        outState.putBoolean(REFUSED, refused)
    }

    override fun CoroutineScope.update() {
        launch {
            app.pairing.collectLatest { window ->
                if (window == null) return@collectLatest show(null)
                window.state.combine(window.lastFailure, ::Pair).collectLatest { (state, failure) ->
                    show(state, failure)
                    while (state is PairingWindowState.Advertising) {
                        val left = (state.closesAtMillis - SystemClock.elapsedRealtime()).coerceAtLeast(0) / 1000
                        setText(R.id.countdown, getString(R.string.closes_in, left / 60, left % 60))
                        delay(1000)
                    }
                }
            }
        }
    }

    /** Leaving the screen for good closes the window: nobody would know that the lamp can still be paired. */
    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        if (isFinishing) app.closePairing()
        super.onDestroy()
    }

    internal fun show(state: PairingWindowState?, failure: PairingFailure? = null) {
        setText(R.id.countdown, null)
        if (state != null && !state.isFinal) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        show(page(state, failure))
        handler.removeCallbacksAndMessages(null)
        // Whoever does not press Done sees the lamp all the same.
        if (state == PairingWindowState.Paired) handler.postDelayed(::finish, PAIRED_SHOWN_MS)
    }

    private fun page(state: PairingWindowState?, failure: PairingFailure?): Page {
        val stop = listOf(Choice(R.string.stop_pairing) { app.closePairing() })
        return when (state) {
            null -> if (agreed) problem(app.gadget.pairing.check().firstOrNull()) else notice()
            PairingWindowState.Starting -> page(R.string.starting_title, R.string.starting_text, stop)
            is PairingWindowState.BluetoothBusy ->
                Page(getString(R.string.busy_title), getString(R.string.busy_text, state.code), choices = stop)
            is PairingWindowState.Advertising -> Page(
                getString(R.string.advertising_title),
                listOfNotNull(
                    failure?.text(this),
                    getString(R.string.advertising_text),
                    getString(R.string.no_token_text).takeUnless { state.hasSdkToken },
                ).joinToString("\n\n"),
                large = state.bleName,
                choices = stop,
            )
            PairingWindowState.PhoneConnected -> page(R.string.phone_title, R.string.phone_text, stop)
            PairingWindowState.Confirmed ->
                Page(getString(R.string.confirmed_title), failure?.text(this) ?: getString(R.string.confirmed_text), choices = stop)
            PairingWindowState.Saving -> page(R.string.saving_title, R.string.saving_text, stop)
            PairingWindowState.Paired -> Page(
                getString(R.string.paired_title),
                getString(if (mayNotify()) R.string.paired_text else R.string.paired_ask_text),
                choices = listOf(Choice(R.string.done, ::askToNotify)),
            )
            is PairingWindowState.Closed -> closed(state.reason)
        }
    }

    private fun page(title: Int, text: Int, choices: List<Choice>) =
        Page(getString(title), getString(text), choices = choices)

    /** The Gadget SDK Terms ask for this: people are told what the gadget does with their information before they pair. */
    private fun notice() = Page(
        getString(R.string.notice_title),
        app.gadget.config.dataNotice,
        choices = listOf(Choice(R.string.agree, ::proceed), Choice(R.string.cancel, ::finish)),
    )

    private fun closed(reason: PairingClosedReason): Page {
        val again = Choice(R.string.try_again, ::proceed)
        val back = Choice(R.string.back, ::finish)
        val choices = when (reason) {
            PairingClosedReason.AlreadyPaired, PairingClosedReason.BluetoothUnsupported,
            PairingClosedReason.CannotAdvertise, PairingClosedReason.StateUnreadable,
            -> listOf(back)
            PairingClosedReason.TimedOut, PairingClosedReason.Cancelled, PairingClosedReason.AlreadyOpen,
            PairingClosedReason.PermissionMissing, PairingClosedReason.BluetoothOff, PairingClosedReason.BluetoothFailed,
            PairingClosedReason.StorageUnavailable,
            -> listOf(again, back)
        }
        return Page(getString(R.string.closed_title), reason.text(this), choices = choices)
    }

    /** Null once nothing is in the way: the person is back from the settings, or the process was started again. */
    internal fun problem(problem: PairingProblem?): Page {
        val again = Choice(R.string.try_again, ::proceed)
        val back = Choice(R.string.back, ::finish)
        val (text, choices) = when (problem) {
            null ->
                return page(R.string.ready_title, R.string.ready_text, listOf(Choice(R.string.start_pairing, ::proceed), back))
            is PairingProblem.MissingPermissions -> problem.text(this) to
                listOf(if (refused) Choice(R.string.settings, ::openAppSettings) else again, back)
            PairingProblem.BluetoothOff -> problem.text(this) to
                listOf(Choice(R.string.bluetooth_settings, ::openBluetoothSettings), again)
            PairingProblem.StorageUnavailable -> problem.text(this) to listOf(again, back)
            PairingProblem.BluetoothUnsupported, PairingProblem.CannotAdvertise, PairingProblem.StateUnreadable ->
                problem.text(this) to listOf(back)
        }
        return Page(getString(R.string.problem_title), text, choices = choices)
    }

    /** Opens the window, or says what is in the way. A missing permission is asked for. */
    private fun proceed() {
        agreed = true
        app.dismissPairing()
        val problem = app.gadget.pairing.check().firstOrNull()
        when (problem) {
            null -> app.gadget.pairing.open()
            is PairingProblem.MissingPermissions ->
                requestPermissions(problem.permissions.toTypedArray(), ASKED_FOR_BLUETOOTH)
            else -> show(problem(problem))
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        when {
            requestCode == ASKED_TO_NOTIFY -> finish()
            // Without an answer, as when the screen is turned meanwhile, the page stays as it is.
            grantResults.isEmpty() -> Unit
            grantResults.all { it == PackageManager.PERMISSION_GRANTED } -> proceed()
            else -> {
                // After the first refusal Android still asks once more.
                refused = permissions.none(::shouldShowRequestPermissionRationale)
                show(problem(app.gadget.pairing.check().firstOrNull()))
            }
        }
    }

    private fun mayNotify() = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun askToNotify() {
        handler.removeCallbacksAndMessages(null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !mayNotify()) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), ASKED_TO_NOTIFY)
        } else {
            finish()
        }
    }

    private fun openAppSettings() = openSettings(
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)),
    )

    private fun openBluetoothSettings() = openSettings(Intent(Settings.ACTION_BLUETOOTH_SETTINGS))

    /** Not every device without a touch screen has all of Android's settings. */
    private fun openSettings(intent: Intent) {
        try {
            startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private companion object {
        const val AGREED = "agreed"
        const val REFUSED = "refused"
        const val ASKED_FOR_BLUETOOTH = 1
        const val ASKED_TO_NOTIFY = 2
        const val PAIRED_SHOWN_MS = 8_000L
    }
}
