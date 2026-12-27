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

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** What Android itself refuses, and what it does at boot, needs an app without instrumentation: tools/service_test.py. */
class MuseGadgetServiceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val notifications = context.getSystemService(NotificationManager::class.java)
    private val state get() = MuseGadgetService.state.value
    private val shown: Notification? get() = notifications.activeNotifications.singleOrNull()?.notification
    private val text get() = shown?.extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()

    /** Long enough for Android 12 and later, which may show the notification of such a service only after 10 s. */
    private fun waitFor(what: String, condition: () -> Boolean) = runBlocking {
        try {
            withTimeout(20.seconds) { while (!condition()) delay(20) }
        } catch (error: Exception) {
            throw AssertionError("not $what: $state, $text", error)
        }
    }

    init {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val permission = android.Manifest.permission.POST_NOTIFICATIONS
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, permission)
        }
    }

    @After
    fun end() {
        MuseGadgetService.notification = null
        MuseGadgetService.stop()
        waitFor("gone") { shown == null }
    }

    @Test
    fun itShowsTheGadget() {
        MuseGadgetService.start(context)
        waitFor("running") { state == GadgetServiceState.Running && text == "Not started" }
        val muse = FakeMuse()
        val config = GadgetConfig("acme-lamp", "Acme Lamp", "Desk lamp", "1.0.0", dataNotice = "It is a lamp.")
        val gadget = MuseGadget.create(context, config, muse.parts({ MemoryStore() }))
        try {
            gadget.start()
            waitFor("shown") { text == "Not paired" }
            assertEquals("Desk lamp", shown?.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString())
        } finally {
            runBlocking { gadget.close() }
            muse.close()
        }
        MuseGadgetService.stop()
        assertEquals(GadgetServiceState.Stopped, state)
        waitFor("gone") { shown == null }
    }

    @Test
    fun theAppCanMakeTheNotification() {
        MuseGadgetService.notification = GadgetNotification { context, state ->
            Notification.Builder(context, MuseGadgetService.CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_menu_info_details).setContentText("mine, $state").build()
        }
        MuseGadgetService.start(context)
        waitFor("the app's") { text == "mine, null" }
        MuseGadgetService.stop()
        waitFor("gone") { shown == null }
        MuseGadgetService.notification = GadgetNotification { _, _ -> error("synthetic") }
        MuseGadgetService.start(context)
        waitFor("the SDK's own") { text == "Not started" }
    }

    /** Android ends an app whose service stops before it is in the foreground. */
    @Test
    fun aStopRightAfterAStartIsNoCrash() {
        repeat(5) {
            instrumentation.runOnMainSync {
                MuseGadgetService.start(context)
                MuseGadgetService.stop()
            }
            assertEquals(GadgetServiceState.Stopped, state)
            instrumentation.waitForIdleSync()
        }
        waitFor("gone") { shown == null && state == GadgetServiceState.Stopped }
        MuseGadgetService.start(context)
        waitFor("running") { state == GadgetServiceState.Running }
    }

    private fun gadget(muse: FakeMuse) = MuseGadget.create(
        context, GadgetConfig("acme-lamp", "Acme Lamp", "Desk lamp", "1.0.0", dataNotice = "It is a lamp."),
        muse.parts({ MemoryStore() }),
    )

    private fun shell(command: String) =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().toString(Charsets.UTF_8) }

    /** In the moment after Android told the service of its start (its message 115), and before it ends it. */
    @Test
    fun aStartWhileAnEarlierStopIsHonouredCounts() {
        val started = CountDownLatch(1)
        instrumentation.runOnMainSync {
            var isStart = false
            Looper.getMainLooper().setMessageLogging { line ->
                if (line.startsWith(">")) isStart = "ActivityThread\$H" in line && line.trim().endsWith(": 115")
                if (line.startsWith("<") && isStart) {
                    Looper.getMainLooper().setMessageLogging(null)
                    MuseGadgetService.start(context)
                    started.countDown()
                }
            }
            MuseGadgetService.start(context)
            MuseGadgetService.stop()
        }
        assertTrue("SERVICE_ARGS was seen", started.await(20, TimeUnit.SECONDS))
        waitFor("running") { state == GadgetServiceState.Running }
        // The first one's end comes after its last start, if at all.
        Thread.sleep(500)
        assertEquals(GadgetServiceState.Running, state)
        waitFor("shown") { shown != null }
    }

    /** The stop comes while the notification is being made, and Android's end of the service a second after it. */
    @Test
    fun aStopTakesTheNotificationAwayForGood() {
        val stopped = CountDownLatch(1)
        MuseGadgetService.notification = GadgetNotification { context, state ->
            if (state != null && stopped.count > 0) {
                MuseGadgetService.stop()
                Handler(Looper.getMainLooper()).postAtFrontOfQueue {
                    stopped.countDown()
                    Thread.sleep(1500)
                }
            }
            Notification.Builder(context, MuseGadgetService.CHANNEL_ID).setOngoing(true)
                .setSmallIcon(android.R.drawable.ic_menu_info_details).setContentText("mine").build()
        }
        MuseGadgetService.start(context)
        waitFor("shown") { text == "mine" }
        val muse = FakeMuse()
        val gadget = gadget(muse)
        try {
            assertTrue(stopped.await(20, TimeUnit.SECONDS))
            Thread.sleep(700)
            assertNull(shown)
            Thread.sleep(2000)
            assertNull(shown)
        } finally {
            runBlocking { gadget.close() }
            muse.close()
        }
    }

    private fun atBoot() = MuseGadgetBootReceiver().onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))

    private val owned = GadgetRecord(
        Identity("02:00:00:00:00:01"),
        pairing = SavedPairing("p-1", "gadget-000001", "synthetic-a0", "synthetic-r0", "", "", "", null, 5, "none"),
    )

    /** The app's gadget during [test], with [store] opened when that is asked for. */
    private fun withGadget(store: () -> StateStore, test: (MuseGadget) -> Unit) {
        val muse = FakeMuse()
        val config = GadgetConfig("acme-lamp", "Acme Lamp", "Desk lamp", "1.0.0", dataNotice = "It is a lamp.")
        val gadget = MuseGadget.create(context, config, muse.parts(store))
        try {
            test(gadget)
        } finally {
            runBlocking { gadget.close() }
            muse.close()
        }
    }

    @Test
    fun atBootItStaysOnlyForAGadgetWithAnOwner() {
        // An earlier wish of the app's, which a stop has taken back.
        MuseGadgetService.start(context)
        waitFor("running") { state == GadgetServiceState.Running }
        MuseGadgetService.stop()
        waitFor("gone") { shown == null }
        for (saved in listOf(null, "damaged".toByteArray())) {
            val read = CountDownLatch(1)
            withGadget({ read.await(); MemoryStore(saved) }) {
                atBoot()
                waitFor("running") { state == GadgetServiceState.Running && shown != null }
                Thread.sleep(4_000)
                assertEquals("while nobody knows", GadgetServiceState.Running, state)
                read.countDown()
                waitFor("ended") { state == GadgetServiceState.Stopped && shown == null }
            }
        }
        withGadget({ MemoryStore(owned.encode()) }) { gadget ->
            atBoot()
            waitFor("running for an owner") { state == GadgetServiceState.Running && text == "Not started" }
            Thread.sleep(2_000)
            assertEquals(GadgetServiceState.Running, state)
            assertTrue(runBlocking { gadget.unpair() })
            waitFor("ended with the pairing") { state == GadgetServiceState.Stopped && shown == null }
        }
    }

    @Test
    fun aServiceThatTheAppAskedForStaysWithoutAnOwner() = withGadget({ MemoryStore() }) {
        val byTheApp = { MuseGadgetService.start(context) }
        for (starts in listOf(listOf(byTheApp, ::atBoot), listOf(::atBoot, byTheApp))) {
            instrumentation.runOnMainSync { starts.forEach { it() } }
            waitFor("running") { state == GadgetServiceState.Running && text == "Not paired" }
            Thread.sleep(1_000)
            assertEquals(GadgetServiceState.Running, state)
            MuseGadgetService.stop()
            waitFor("gone") { shown == null }
        }
    }

    /** Android may put the first notification over a later one, as it did in 2 of 5 such starts on Android 16. */
    @Test
    fun aChangeRightAfterTheStartIsShown() {
        repeat(6) {
            MuseGadgetService.start(context)
            waitFor("running") { text == "Not started" }
            val muse = FakeMuse()
            val gadget = gadget(muse)
            try {
                waitFor("shown") { text == "Not paired" }
            } finally {
                runBlocking { gadget.close() }
                muse.close()
            }
            MuseGadgetService.stop()
            waitFor("gone") { shown == null }
        }
    }

    @Test
    fun aNotificationThatAndroidWouldNotTakeIsReplaced() {
        fun builder(channel: String) = Notification.Builder(context, channel).setContentText("mine")
        val icon = android.R.drawable.ic_menu_info_details
        val bad = mapOf<String, () -> Notification?>(
            "null" to { null },
            "without an icon" to { builder(MuseGadgetService.CHANNEL_ID).build() },
            "with an unknown channel" to { builder("synthetic").setSmallIcon(icon).build() },
            "too large" to {
                builder(MuseGadgetService.CHANNEL_ID).setSmallIcon(icon)
                    .addExtras(Bundle().apply { putByteArray("x", ByteArray(3_000_000)) }).build()
            },
        )
        for ((what, make) in bad) {
            // Before Android 10 nothing tells that the first one was too large.
            val fromTheStart = what != "too large" || Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
            MuseGadgetService.notification = GadgetNotification { _, state ->
                if (state != null || fromTheStart) make() else null
            }
            MuseGadgetService.start(context)
            waitFor("the SDK's own for one $what") { text == "Not started" && state == GadgetServiceState.Running }
            val muse = FakeMuse()
            val gadget = gadget(muse)
            try {
                waitFor("nor later, $what") { text == "Not paired" }
            } finally {
                runBlocking { gadget.close() }
                muse.close()
            }
            MuseGadgetService.stop()
            waitFor("gone") { shown == null }
        }
    }

    @Test
    fun aServiceKeptOutOfTheForegroundIsToldToBe() {
        assumeTrue("Android 10", Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
        shell("cmd appops set ${context.packageName} START_FOREGROUND ignore")
        try {
            MuseGadgetService.start(context)
            waitFor("refused") { state == GadgetServiceState.Refused(ServiceRefusedReason.Restricted) }
        } finally {
            shell("cmd appops set ${context.packageName} START_FOREGROUND default")
        }
        MuseGadgetService.start(context)
        waitFor("running after all") { state == GadgetServiceState.Running }
    }

    private fun refusing(start: () -> ComponentName?) = object : ContextWrapper(context) {
        override fun startForegroundService(service: Intent) = start()
    }

    @Test
    fun whatAndroidRefusesIsTold() {
        MuseGadgetService.start(refusing { null })
        assertEquals(GadgetServiceState.Refused(ServiceRefusedReason.NotDeclared), state)
        MuseGadgetService.start(refusing { throw SecurityException("synthetic") })
        assertEquals(GadgetServiceState.Refused(ServiceRefusedReason.PermissionMissing), state)
        MuseGadgetService.start(refusing { throw IllegalStateException("synthetic") })
        assertEquals(GadgetServiceState.Refused(ServiceRefusedReason.Failed), state)
        MuseGadgetService.start(context)
        waitFor("running after all") { state == GadgetServiceState.Running }
    }

    @Test
    fun aStartInTheBackgroundIsRefused() {
        assumeTrue("Android 12", Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        MuseGadgetService.start(refusing { throw ForegroundServiceStartNotAllowedException("synthetic") })
        assertEquals(GadgetServiceState.Refused(ServiceRefusedReason.InBackground), state)
    }

    @Test
    fun withoutItsPermissionItIsNotStarted() {
        assumeTrue("Android 9", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        val denied = object : ContextWrapper(context) {
            override fun checkSelfPermission(permission: String) = PackageManager.PERMISSION_DENIED
        }
        MuseGadgetService.start(denied)
        assertEquals(GadgetServiceState.Refused(ServiceRefusedReason.PermissionMissing), state)
    }

    @Test
    fun theBootReceiverActsOnItsTwoBroadcastsOnly() {
        val receiver = MuseGadgetBootReceiver()
        for (action in listOf(null, Intent.ACTION_USER_PRESENT, Intent.ACTION_LOCKED_BOOT_COMPLETED)) {
            receiver.onReceive(refusing { throw AssertionError("started for $action") }, Intent(action))
        }
        for (action in listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) {
            var started = 0
            receiver.onReceive(refusing { started++; ComponentName(context, "synthetic") }, Intent(action))
            assertEquals(action, 1, started)
        }
    }
}
