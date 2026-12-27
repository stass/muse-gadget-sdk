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
import com.musegadgets.gadget.GadgetServiceState
import com.musegadgets.gadget.GadgetState
import com.musegadgets.gadget.NotPairedReason
import com.musegadgets.gadget.PairingClosedReason
import com.musegadgets.gadget.PairingFailure
import com.musegadgets.gadget.PairingProblem
import com.musegadgets.gadget.ServiceRefusedReason
import com.musegadgets.gadget.WaitingFor

// What each state of the SDK means to a person. The `when`s of the gadget and the pairing have no
// `else`, so that a new state does not compile without words.

/** A gadget with an owner, connected or not. */
val GadgetState.isPaired: Boolean get() = this is GadgetState.Offline || this is GadgetState.Connected

fun GadgetState.title(context: Context): String = context.getString(
    when (this) {
        GadgetState.Loading -> R.string.loading_title
        GadgetState.Stopped -> R.string.stopped_title
        GadgetState.StorageUnavailable -> R.string.storage_title
        GadgetState.Unreadable -> R.string.unreadable_title
        is GadgetState.NotPaired -> R.string.not_paired_title
        is GadgetState.Offline -> when (waitingFor) {
            WaitingFor.Network -> R.string.network_title
            WaitingFor.Connection -> R.string.connection_title
            WaitingFor.Muse -> R.string.muse_title
            WaitingFor.Token -> R.string.token_wait_title
        }
        is GadgetState.Connected -> R.string.connected_title
    },
)

fun GadgetState.text(context: Context): String = when (this) {
    GadgetState.Loading -> context.getString(R.string.loading_text)
    GadgetState.Stopped -> context.getString(R.string.stopped_text)
    GadgetState.StorageUnavailable -> context.getString(R.string.storage_text)
    GadgetState.Unreadable -> context.getString(R.string.unreadable_text)
    is GadgetState.NotPaired -> context.getString(
        when (reason) {
            NotPairedReason.NoPairing -> R.string.no_pairing_text
            NotPairedReason.Unpaired -> R.string.unpaired_text
            NotPairedReason.RemovedByMuse -> R.string.removed_text
            NotPairedReason.TokenRevoked -> R.string.revoked_text
        },
    )
    is GadgetState.Offline -> context.getString(
        when (waitingFor) {
            WaitingFor.Network -> R.string.network_text
            WaitingFor.Connection -> R.string.connection_text
            WaitingFor.Muse -> R.string.muse_text
            WaitingFor.Token -> R.string.token_wait_text
        },
    )
    // The name tells the person whose Muse has the lamp. It belongs on the screen, and in no log.
    is GadgetState.Connected ->
        museName?.let { context.getString(R.string.connected_text, it) } ?: context.getString(R.string.connected_unnamed_text)
}

fun PairingProblem.text(context: Context): String = context.getString(
    when (this) {
        is PairingProblem.MissingPermissions -> R.string.problem_permission
        PairingProblem.BluetoothUnsupported -> R.string.problem_unsupported
        PairingProblem.BluetoothOff -> R.string.problem_bluetooth_off
        PairingProblem.CannotAdvertise -> R.string.problem_cannot_advertise
        PairingProblem.StateUnreadable -> R.string.unreadable_text
        PairingProblem.StorageUnavailable -> R.string.storage_text
    },
)

fun PairingFailure.text(context: Context): String = context.getString(
    when (this) {
        PairingFailure.NotConfirmed -> R.string.failure_not_confirmed
        PairingFailure.PhoneLeft -> R.string.failure_phone_left
        PairingFailure.TimedOut -> R.string.failure_timed_out
        PairingFailure.NotUnderstood -> R.string.failure_not_understood
        PairingFailure.NoNetwork -> R.string.failure_no_network
        PairingFailure.MuseUnreachable -> R.string.failure_unreachable
        PairingFailure.AccessRefused -> R.string.failure_refused
        PairingFailure.NoMuse -> R.string.failure_no_muse
        PairingFailure.NotSaved -> R.string.failure_not_saved
    },
)

fun PairingClosedReason.text(context: Context): String = context.getString(
    when (this) {
        PairingClosedReason.TimedOut -> R.string.closed_timed_out
        PairingClosedReason.Cancelled -> R.string.closed_cancelled
        PairingClosedReason.AlreadyPaired -> R.string.closed_already_paired
        PairingClosedReason.AlreadyOpen -> R.string.closed_already_open
        PairingClosedReason.PermissionMissing -> R.string.problem_permission
        PairingClosedReason.BluetoothUnsupported -> R.string.problem_unsupported
        PairingClosedReason.BluetoothOff -> R.string.problem_bluetooth_off
        PairingClosedReason.CannotAdvertise -> R.string.problem_cannot_advertise
        PairingClosedReason.BluetoothFailed -> R.string.closed_failed
        PairingClosedReason.StateUnreadable -> R.string.unreadable_text
        PairingClosedReason.StorageUnavailable -> R.string.storage_text
    },
)

/** Null if there is nothing that a person should know. */
fun GadgetServiceState.text(context: Context): String? = when (this) {
    GadgetServiceState.Stopped, GadgetServiceState.Running -> null
    is GadgetServiceState.Refused -> context.getString(
        when (reason) {
            ServiceRefusedReason.InBackground -> R.string.service_in_background
            // The others are for the app's maker, who finds the reason in the list of events.
            else -> R.string.service_refused
        },
    )
}

fun LampState.text(context: Context): String = when {
    picture != null -> context.getString(R.string.lamp_picture)
    on -> context.getString(R.string.lamp_on, context.getString(color.label), brightness)
    else -> context.getString(R.string.lamp_off)
}
