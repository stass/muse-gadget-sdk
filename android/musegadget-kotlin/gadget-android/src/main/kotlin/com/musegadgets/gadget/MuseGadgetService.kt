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

import android.Manifest
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import java.util.concurrent.Executor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch

/** What [MuseGadgetService] is doing. It says nothing about the gadget, which can be connected without the service. */
public sealed class GadgetServiceState {
    public data object Stopped : GadgetServiceState()

    public data object Running : GadgetServiceState()

    /** Android did not let it start. The app goes on, but Android may end its process as soon as nobody sees the app. */
    public data class Refused(public val reason: ServiceRefusedReason) : GadgetServiceState()
}

public enum class ServiceRefusedReason {
    /** From Android 12 on, an app that nobody sees may not start it. Start it from an activity, or at boot. */
    InBackground,

    /**
     * A permission that the service or its type needs is not there. The SDK's manifest declares those of the type it uses:
     * the app removed one, or chose another type.
     */
    PermissionMissing,

    /** The app removed the service from its manifest, or disabled it. */
    NotDeclared,

    /**
     * Android took the start and then silently kept the service out of the foreground, as it does when a person or the
     * device's maker restricts the app in the background. A person can allow it in the app's battery settings. Android
     * tells this from version 10 on; before that the state is [GadgetServiceState.Running].
     */
    Restricted,

    /** Android refused for another reason. The log names the exception. */
    Failed,
}

/** Makes the notification of [MuseGadgetService], on the main thread, at the start and at each change of the state. */
public fun interface GadgetNotification {
    /**
     * [state] is null while the process has no gadget. The SDK shows its own notification instead of null, if this throws
     * an exception, and instead of one that Android does not take: without a small icon, without a channel that exists, or
     * too large. Only on Android 8 and 9 does one that is too large as the service starts still end the app.
     */
    public fun build(context: Context, state: GadgetState?): Notification?
}

/**
 * Keeps the app's process alive, and with it the gadget, while the app is not on the screen. It is a foreground service
 * of the type `connectedDevice`, so Android shows a notification for as long as it runs. It does nothing itself: the
 * gadget must be made and started in `Application.onCreate`, because Android starts the service again in a new process
 * after it ended the old one.
 *
 * Call [start] while the app is on the screen. To start it at boot too, see [MuseGadgetBootReceiver]. An app that is
 * always on the screen needs no service.
 *
 * A service that the app has asked for with [start] runs until [stop]. One that Android started again in a new process, or
 * that the boot receiver started, has only the gadget's connection to keep. It ends by itself once the gadget is known to
 * be [GadgetState.NotPaired] or [GadgetState.Unreadable], unless the app has called [start] by then. As that must first be
 * read, its notification can be seen for a moment.
 *
 * An app whose service must run without an owner too calls [start] in each `Application.onCreate`, and turns the boot
 * receiver on. Android may refuse that start, but the service that the receiver or Android starts next then stays.
 *
 * An app can give the service another type in its manifest, but not `shortService`, `dataSync` or `mediaProcessing`:
 * Android allows those only for minutes or hours, and then ends the app.
 *
 * From Android 13 on the notification is seen only if the app declares `POST_NOTIFICATIONS` and the person grants it. The
 * service runs without it.
 */
public class MuseGadgetService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + mainThread)

    // Dispatchers.Main would need one more library in every app.
    private val mainThread get() = Handler(Looper.getMainLooper()).let { handler ->
        Executor { handler.post(it) }.asCoroutineDispatcher()
    }
    private val notifications get() = getSystemService(NotificationManager::class.java)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val refused = enterForeground()
        synchronized(lock) {
            if (refused != null) return end(GadgetServiceState.Refused(refused))
            instance = this
            shown.value = GadgetServiceState.Running
        }
        log("the service runs")
        if (MuseGadget.current.value == null) log("the service runs, but Application.onCreate made no gadget")
        showChanges()
        endIfUnneeded()
    }

    private fun enterForeground(): ServiceRefusedReason? {
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.musegadget_channel), NotificationManager.IMPORTANCE_LOW),
        )
        val state = MuseGadget.current.value?.state?.value
        val apps = appsNotification(state)
        if (apps != null && enterForeground(apps) == null) return null
        return enterForeground(ownNotification(state))
    }

    private fun enterForeground(made: Notification): ServiceRefusedReason? {
        try {
            startForeground(NOTIFICATION_ID, made)
        } catch (error: RuntimeException) {
            return reason(error)
        }
        // Some failures Android tells nobody of: the app-op of a restricted app, a notification that is too large.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || foregroundServiceType != 0) return null
        // Up to Android 13 an app may take the type away, and then this says nothing.
        val declared = packageManager.getServiceInfo(ComponentName(this, MuseGadgetService::class.java), 0)
        if (declared.foregroundServiceType == 0) return null
        log("Android keeps the service out of the foreground")
        return ServiceRefusedReason.Restricted
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun showChanges() = scope.launch {
        // Android posts the first one in its own time, and would put it over one that comes right after.
        delay(FIRST_POST_MS)
        MuseGadget.current.flatMapLatest { it?.state ?: flowOf(null) }.distinctUntilChanged().collect { state ->
            val apps = appsNotification(state)
            if (apps == null || !show(apps)) show(ownNotification(state))
        }
    }

    /** Only now, for Android wants a notification within seconds of the start, and reading the storage can take longer. */
    @OptIn(ExperimentalCoroutinesApi::class)
    private fun endIfUnneeded() = scope.launch {
        MuseGadget.current.flatMapLatest { it?.state ?: flowOf(null) }.collect { state ->
            if (state !is GadgetState.NotPaired && state != GadgetState.Unreadable) return@collect
            synchronized(lock) {
                if (asked || instance !== this@MuseGadgetService) return@collect
                log("the service ends: the gadget has no owner")
                end(GadgetServiceState.Stopped)
            }
        }
    }

    /** False if Android does not take it. */
    private fun show(made: Notification): Boolean = try {
        // After [end] nothing would take the notification away again.
        synchronized(lock) { if (instance === this) notifications.notify(NOTIFICATION_ID, made) }
        true
    } catch (error: RuntimeException) {
        log("a notification was refused: ${error.javaClass.simpleName}")
        false
    }

    /** Android ends the app if the service stops before it is in the foreground, so [stop] leaves that to here. */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        synchronized(lock) { if (stopped) end(GadgetServiceState.Stopped) }
        return START_STICKY
    }

    /** With [lock] held, so that a [start] after this finds no instance and asks Android for a new one. */
    private fun end(state: GadgetServiceState) {
        instance = null
        shown.value = state
        stopSelf()
    }

    override fun onDestroy() {
        scope.cancel()
        synchronized(lock) {
            if (instance === this) {
                instance = null
                shown.value = GadgetServiceState.Stopped
            }
        }
        notifications.cancel(NOTIFICATION_ID)
        super.onDestroy()
    }

    private fun appsNotification(state: GadgetState?): Notification? {
        val made = try {
            notification?.build(this, state) ?: return null
        } catch (error: Exception) {
            log("the app's notification failed: ${error.javaClass.simpleName}")
            return null
        }
        // Android would not throw for these, but end the app later.
        if (made.smallIcon != null && made.channelId?.let(notifications::getNotificationChannel) != null) return made
        log("the app's notification has no small icon, or no channel that exists")
        return null
    }

    private fun ownNotification(state: GadgetState?): Notification {
        val text = when (state) {
            is GadgetState.Connected -> R.string.musegadget_connected
            is GadgetState.Offline ->
                if (state.waitingFor == WaitingFor.Network) R.string.musegadget_no_network else R.string.musegadget_connecting
            is GadgetState.NotPaired -> R.string.musegadget_not_paired
            GadgetState.StorageUnavailable, GadgetState.Unreadable -> R.string.musegadget_no_storage
            GadgetState.Loading -> R.string.musegadget_loading
            GadgetState.Stopped, null -> R.string.musegadget_stopped
        }
        val app = packageManager.getLaunchIntentForPackage(packageName)
            ?.let { PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE) }
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.musegadget_notification)
            .setContentTitle(MuseGadget.current.value?.config?.displayName ?: getString(R.string.musegadget_channel))
            .setContentText(getString(text))
            .setContentIntent(app)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setShowWhen(false)
            .build()
    }

    public companion object {
        /** The channel of the service's notification. It is there once the service has started. */
        public const val CHANNEL_ID: String = "musegadget"
        private const val NOTIFICATION_ID = 0x6d67

        /** Seen to take 0.2 s on an idle device; at boot it is not idle. */
        private const val FIRST_POST_MS = 3_000L

        /**
         * Makes the notification in place of the SDK's own; null for that one. Set it in `Application.onCreate`, before
         * the service can start. Use [CHANNEL_ID] or a channel of your own that exists. The Muse's name in the state is its owner's, and a notification can be seen on
         * a locked screen.
         *
         * To change only the words, or to translate them, give the app strings with the names of the SDK's, which start
         * with `musegadget_`.
         */
        @JvmStatic
        @Volatile
        public var notification: GadgetNotification? = null

        private val lock = Any()

        // Guarded by [lock].
        private val shown = MutableStateFlow<GadgetServiceState>(GadgetServiceState.Stopped)
        private var instance: MuseGadgetService? = null

        /** Whether [stop] came after the last [start]. */
        private var stopped = false

        /** Whether the app itself wants the service: the last [start] in this process came after the last [stop]. */
        private var asked = false

        /** What the service is doing. Nothing else tells an app that Android refused a [start], or why. */
        @JvmStatic
        public val state: StateFlow<GadgetServiceState> = shown.asStateFlow()

        /**
         * Starts the service, if it does not run. Never throws for what Android refuses: [state] tells that, at once or
         * a moment later. From this call on the app wants the service, until [stop] or the end of the process: also one that
         * the boot receiver or Android starts then does not end by itself.
         */
        @JvmStatic
        public fun start(context: Context) {
            synchronized(lock) {
                asked = true
                startUnasked(context)
            }
        }

        /** Starts it for as long as the gadget has an owner. */
        internal fun startUnasked(context: Context) {
            synchronized(lock) {
                stopped = false
                if (instance == null) refusal(context)?.let { shown.value = GadgetServiceState.Refused(it) }
            }
        }

        /** Asks Android to start it. Null if Android agreed, for now. */
        private fun refusal(context: Context): ServiceRefusedReason? {
            // Without it, Android would start the service, and then end the app because it does not get to the foreground.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                context.checkSelfPermission(Manifest.permission.FOREGROUND_SERVICE) != PackageManager.PERMISSION_GRANTED
            ) {
                return ServiceRefusedReason.PermissionMissing.also { log("the service has no permission") }
            }
            return try {
                val found = context.startForegroundService(Intent(context, MuseGadgetService::class.java))
                if (found == null) ServiceRefusedReason.NotDeclared.also { log("the service is not declared") } else null
            } catch (error: RuntimeException) {
                reason(error)
            }
        }

        private fun reason(error: RuntimeException): ServiceRefusedReason {
            log("Android refused the service: ${error.javaClass.simpleName}")
            return when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && error is ForegroundServiceStartNotAllowedException ->
                    ServiceRefusedReason.InBackground
                error is SecurityException -> ServiceRefusedReason.PermissionMissing
                else -> ServiceRefusedReason.Failed
            }
        }

        /** Stops the service and removes its notification. The gadget goes on for as long as the process lives. */
        @JvmStatic
        public fun stop() {
            synchronized(lock) {
                stopped = true
                asked = false
                instance?.end(GadgetServiceState.Stopped)
                shown.value = GadgetServiceState.Stopped
            }
        }

        private fun log(line: String) {
            MuseGadget.log(line)
        }
    }
}
