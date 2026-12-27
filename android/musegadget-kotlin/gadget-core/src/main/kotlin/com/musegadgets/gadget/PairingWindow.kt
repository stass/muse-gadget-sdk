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

/** Why a phone that began to pair the gadget did not get through. The window stays open, so it can try again. */
public enum class PairingFailure {
    /** It left, or took too long, before the person confirmed the pairing in the Muse app. */
    NotConfirmed,

    /** The connection to it ended after that, and the gadget does not know why. */
    PhoneLeft,

    /** It took too long after that. */
    TimedOut,

    /** What it sent was damaged, or was not what this version of the SDK expects. */
    NotUnderstood,

    /** This device was not online. */
    NoNetwork,

    /** Muse's servers were not reached, or gave no usable answer. */
    MuseUnreachable,

    /** Muse's servers refused the access that the phone gave the gadget. */
    AccessRefused,

    /** Muse's servers know no Muse that the gadget could connect to. */
    NoMuse,

    /** The gadget could not save the pairing. The device's storage may be full. */
    NotSaved,
}
