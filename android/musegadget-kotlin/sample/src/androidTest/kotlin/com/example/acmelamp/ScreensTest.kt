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
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.musegadgets.gadget.GadgetServiceState
import com.musegadgets.gadget.GadgetState
import com.musegadgets.gadget.NotPairedReason
import com.musegadgets.gadget.PairingClosedReason
import com.musegadgets.gadget.PairingFailure
import com.musegadgets.gadget.PairingProblem
import com.musegadgets.gadget.PairingWindowState
import com.musegadgets.gadget.ServiceRefusedReason
import com.musegadgets.gadget.WaitingFor
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Shows every state, also those that are hard to get into, and looks for text that is cut off. It tests the size, the
 * direction and the text scale that the device is set to, so run it with several.
 */
@RunWith(AndroidJUnit4::class)
class ScreensTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private inline fun <reified T : Activity> open(): T {
        val intent = Intent(instrumentation.targetContext, T::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return instrumentation.startActivitySync(intent) as T
    }

    private inline fun <reified T : Activity> on(crossinline check: (T) -> Unit) {
        val activity = open<T>()
        try {
            instrumentation.runOnMainSync { check(activity) }
        } finally {
            instrumentation.runOnMainSync(activity::finish)
        }
    }

    private fun Activity.assertAllIsReadable(what: Any?) {
        val screen = findViewById<View>(R.id.screen)
        screen.measure(
            View.MeasureSpec.makeMeasureSpec(screen.width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(screen.height, View.MeasureSpec.EXACTLY),
        )
        screen.layout(screen.left, screen.top, screen.right, screen.bottom)
        val texts = views(screen).filterIsInstance<TextView>().filter { it.isShown }
        assertTrue("$what: nothing is shown", texts.any { it.text.isNotEmpty() })
        for (view in texts) {
            val layout = view.layout
            val name = "$what: ${resources.getResourceEntryName(view.id)}"
            assertTrue("$name is too low", view.height - view.compoundPaddingTop - view.compoundPaddingBottom >= layout.height)
            assertTrue("$name is too narrow", (0 until layout.lineCount).all { layout.getLineMax(it) <= layout.width + 1 })
            assertTrue("$name has dots", (0 until layout.lineCount).all { layout.getEllipsisCount(it) == 0 })
            if (view is Button) assertTrue("$name is small", view.height >= 48 * resources.displayMetrics.density - 1)
        }
    }

    private fun views(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { group -> (0 until group.childCount).flatMap { views(group.getChildAt(it)) } }
            ?: emptyList())

    @Test
    fun mainScreen() = on<MainActivity> { screen ->
        val states = listOf(
            GadgetState.Unreadable, GadgetState.StorageUnavailable, GadgetState.Loading, GadgetState.Stopped,
            GadgetState.Connected(null),
            GadgetState.Connected("A Muse whose owner gave it a rather long name"),
        ) + NotPairedReason.entries.map(GadgetState::NotPaired) + WaitingFor.entries.map(GadgetState::Offline)
        for (state in states) {
            screen.showGadget(state)
            screen.assertAllIsReadable(state)
        }
        for (reason in ServiceRefusedReason.entries) {
            screen.showService(GadgetServiceState.Refused(reason))
            screen.assertAllIsReadable(reason)
        }
        for (color in LampColor.entries) {
            screen.showLamp(LampState(on = true, color))
            screen.assertAllIsReadable(color)
        }
    }

    @Test
    fun pairingScreen() = on<PairActivity> { screen ->
        val states = listOf(
            null, PairingWindowState.Starting, PairingWindowState.BluetoothBusy(2),
            PairingWindowState.Advertising("MuseGadgetABCDEF", 0, true),
            PairingWindowState.Advertising("MuseGadgetABCDEF", 0, false), PairingWindowState.PhoneConnected,
            PairingWindowState.Confirmed, PairingWindowState.Saving, PairingWindowState.Paired,
        ) + PairingClosedReason.entries.map(PairingWindowState::Closed)
        for (state in states) {
            screen.show(state)
            screen.assertAllIsReadable(state)
        }
        for (failure in PairingFailure.entries) {
            for (state in listOf(PairingWindowState.Advertising("MuseGadgetABCDEF", 0, false), PairingWindowState.Confirmed)) {
                screen.show(state, failure)
                val shown = screen.findViewById<TextView>(R.id.text).text
                assertTrue("$failure in $state", failure.text(screen) in shown)
                screen.assertAllIsReadable(failure)
            }
        }
        val problems = listOf(
            PairingProblem.MissingPermissions(emptyList()), PairingProblem.BluetoothUnsupported, PairingProblem.BluetoothOff,
            PairingProblem.CannotAdvertise, PairingProblem.StateUnreadable, PairingProblem.StorageUnavailable, null,
        )
        for (problem in problems) {
            screen.show(screen.problem(problem))
            screen.assertAllIsReadable(problem)
        }
    }

    @Test
    fun thePairedPageGivesWayToTheLamp() {
        val screen = open<PairActivity>()
        fun closesAfter(vararg states: PairingWindowState): Boolean {
            instrumentation.runOnMainSync { states.forEach(screen::show) }
            for (i in 1..100) if (!screen.isFinishing) Thread.sleep(100)
            return screen.isFinishing
        }
        try {
            val timedOut = PairingWindowState.Closed(PairingClosedReason.TimedOut)
            assertFalse("only the page that says so", closesAfter(PairingWindowState.Paired, timedOut))
            assertTrue(closesAfter(PairingWindowState.Paired))
        } finally {
            instrumentation.runOnMainSync(screen::finish)
        }
    }

    @Test
    fun forgettingScreen() = on<ForgetActivity> { screen ->
        for (state in Forgetting.entries) {
            screen.show(screen.page(state))
            screen.assertAllIsReadable(state)
        }
    }

    @Test
    fun otherScreens() {
        on<TokenActivity> { it.assertAllIsReadable("the token") }
        on<EventsActivity> { it.assertAllIsReadable("the events") }
    }

    @Test
    fun largePicturesAreMadeSmaller() {
        val file = ByteArrayOutputStream()
        val large = Bitmap.createBitmap(3000, 100, Bitmap.Config.ARGB_8888)
        large.eraseColor(Color.RED)
        large.compress(Bitmap.CompressFormat.PNG, 100, file)
        val picture = Pictures.decode(file.toByteArray())
        assertNotNull(picture)
        assertEquals(3000 to 100, picture!!.width to picture.height)
        assertTrue(picture.bitmap.width <= 1024)
        assertNull(Pictures.decode("<html>".toByteArray()))
        assertNull(Pictures.decode(ByteArray(0)))
    }

    /** The rules of protocols/DEVICE.md for the guides of this repository, as far as a test can check them. */
    @Test
    fun guideKeepsTheRules() {
        assertTrue(GUIDE.toByteArray().size <= 2048)
        val lines = GUIDE.lines()
        assertTrue(lines.first().startsWith("# "))
        assertEquals(1, lines.count { it.startsWith("# ") })
        assertTrue(listOf("](", "http", "<", "```").none { it in GUIDE })
    }
}
