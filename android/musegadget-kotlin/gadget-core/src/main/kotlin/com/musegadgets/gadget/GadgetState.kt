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

/** What a gadget is doing. */
public sealed class GadgetState {
    /**
     * What the gadget has saved is damaged. It sends nothing and cannot be paired. This does not pass by itself: only a
     * reset by a person, which erases everything, ends it.
     */
    public data object Unreadable : GadgetState()

    /**
     * What the gadget has saved cannot be read just now, so it does not know whether it is paired. It sends nothing and
     * cannot be paired. It keeps trying, so this may pass: do not offer a reset at once, which erases a good pairing.
     */
    public data object StorageUnavailable : GadgetState()

    /**
     * No Muse owns the gadget, whether it is started or not. This does not come between two owners when one replaces the
     * other: `MuseGadget.pairingId` tells when what the app keeps of an owner must go.
     */
    public data class NotPaired(public val reason: NotPairedReason) : GadgetState()

    /** The gadget has not read yet whether it is paired. This is its first state, and passes in a moment. */
    public data object Loading : GadgetState()

    /** The gadget is paired and not started. */
    public data object Stopped : GadgetState()

    /** The gadget is started and paired, and connects by itself as soon as it can. */
    public data class Offline(public val waitingFor: WaitingFor) : GadgetState()

    /**
     * Muse has accepted the gadget and can run its commands. [museName] is the name its owner gave the Muse, null until
     * it is known. It is the owner's: do not log it.
     */
    public data class Connected(public val museName: String?) : GadgetState() {
        override fun toString(): String = "Connected"
    }
}

public enum class NotPairedReason {
    /** There was no pairing when the gadget's process started, or everything was erased. */
    NoPairing,

    /** The gadget was unpaired on the device. */
    Unpaired,

    /** The owner removed the gadget in the Muse app. */
    RemovedByMuse,

    /** Muse no longer accepts the gadget's tokens. */
    TokenRevoked,
}

/** What keeps a gadget from being connected. */
public enum class WaitingFor {
    /** The device is not online, or came online seconds ago and Android has not checked the network yet. */
    Network,

    /** The connection is being made, or was lost or refused and is made again shortly. */
    Connection,

    /** The owner's Muse cannot be reached. It may be asleep, and is asked to wake up. */
    Muse,

    /** Muse refused the gadget's access token, and there is no new one yet. It can take minutes. */
    Token,
}
