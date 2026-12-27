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

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Starts [MuseGadgetService] after the device has booted and after the app was updated. If the gadget turns out to have no
 * owner, the service ends again and takes its notification away: see [MuseGadgetService]. The receiver is off until the
 * app turns it on in its manifest:
 *
 * ```xml
 * <manifest xmlns:android="http://schemas.android.com/apk/res/android"
 *     xmlns:tools="http://schemas.android.com/tools">
 *     <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
 *     <application>
 *         <receiver android:name="com.musegadgets.gadget.MuseGadgetBootReceiver"
 *             android:enabled="true" tools:replace="android:enabled" />
 * ```
 *
 * Android sends neither broadcast to an app that was never opened, or that a person has stopped in the settings. After a
 * boot it sends it once the device has been unlocked.
 */
public class MuseGadgetBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        MuseGadgetService.startUnasked(context)
    }
}
