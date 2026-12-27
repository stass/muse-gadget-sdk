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

import android.app.Activity
import android.app.Application
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * The app that tools/service_test.py starts, reboots, updates and kills, without instrumentation: with it, Android allows
 * what it refuses to others. It has a gadget only from its first [TestActivity] on, so that the other tests have none.
 */
class TestApp : Application() {
    override fun onCreate() {
        super.onCreate()
        if (File(filesDir, MARK).exists()) makeGadget(this)
        if (File(filesDir, ALWAYS).exists()) {
            MuseGadgetService.start(this)
            MuseGadget.log("started in onCreate: ${MuseGadgetService.state.value}")
        }
    }

    companion object {
        const val MARK = "acts-as-an-app"
        const val ALWAYS = "wants-the-service-always"

        fun makeGadget(context: Context) {
            if (MuseGadget.current.value != null) return
            val config = GadgetConfig("acme-lamp", "Acme Lamp", "Desk lamp", "1.0.0", dataNotice = "It is a lamp.")
            // One that is paired must not try its tokens on Muse.
            val parts = MuseGadget.Parts(http = { throw IOException("no network for the tests") })
            val gadget = MuseGadget.create(context, config, parts)
            gadget.start()
            CoroutineScope(Dispatchers.Default).launch {
                gadget.state.first { it != GadgetState.Loading && it != GadgetState.StorageUnavailable }
                // Only the first process has given it one, so any later one has read it.
                MuseGadget.log("the app's gadget has its token: ${gadget.sdkToken.fingerprint != null}")
            }
        }
    }
}

/**
 * With `--ez paired true`, the app's first gadget has an owner; with `--ez unpair true` it loses it. After `--ez always true`
 * the app starts the service in every `Application.onCreate`, as one does whose service has other work too.
 */
class TestActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        File(filesDir, TestApp.MARK).createNewFile()
        if (intent.getBooleanExtra("always", false)) File(filesDir, TestApp.ALWAYS).createNewFile()
        if (intent.getBooleanExtra("paired", false) && MuseGadget.current.value == null) {
            val pairing = SavedPairing("p-1", "gadget-000001", "synthetic-a0", "synthetic-r0", "", "", "", null, 5, "none")
            val record = GadgetRecord(Identity("02:00:00:00:00:01"), pairing = pairing)
            SealedStore.open(this).use { it.write(record.encode()) }
        }
        TestApp.makeGadget(this)
        if (intent.getBooleanExtra("unpair", false)) {
            CoroutineScope(Dispatchers.Default).launch {
                MuseGadget.log("unpaired by the test: ${MuseGadget.current.value?.unpair()}")
            }
        }
        MuseGadget.current.value?.sdkToken?.set("mg" + "st_" + "A".repeat(43))
        MuseGadgetService.start(this)
    }
}

/** Stops the service, and plans a [TestJob]. */
class TestStopper : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        MuseGadgetService.stop()
        val job = JobInfo.Builder(1, ComponentName(context, TestJob::class.java)).setMinimumLatency(3_600_000).build()
        context.getSystemService(JobScheduler::class.java).schedule(job)
    }
}

/** Starts the service from the background. A job may not do that; a receiver may, if the broadcast is adb's. */
class TestJob : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        MuseGadgetService.start(this)
        MuseGadget.log("started by a job: ${MuseGadgetService.state.value}")
        return false
    }

    override fun onStopJob(params: JobParameters?) = false
}
