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

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.StateFlow

/**
 * The gadget's SDK token, which its maker gets at gadgets.muse.ai and enters here once. It is kept, sealed, until it is
 * cleared, also when the gadget is unpaired.
 *
 * The token says who made the gadget. It goes to the phone that pairs the gadget, and to Muse. Without one the Muse app
 * may refuse the gadget. Muse notes it when the gadget is paired, so **a new token counts only once the gadget is paired
 * again**.
 *
 * It is personal. The Gadget SDK Terms (https://gadgets.muse.ai/sdk-terms) say in how many devices, and in which, it may
 * be. If Meta revokes it, remove it from every device you gave to others. Do not show it, log it or publish it;
 * [fingerprint] is there to be shown.
 */
public class GadgetSdkToken internal constructor(
    private val scope: CoroutineScope,
    private val keeper: StateKeeper,
) {
    /**
     * Whether there is a token, be it entered here or built into the app. Once `MuseGadget.state` is
     * [GadgetState.NotPaired] this tells for certain. It stays [SdkTokenState.Unknown] for as long as the saved state
     * cannot be read, and in [GadgetState.Unreadable] that is until [MuseGadget.reset].
     */
    public val state: StateFlow<SdkTokenState> get() = keeper.sdkTokenState

    /** That of [SdkTokenState.Present], to be shown. Null does not mean that there is no token: ask [state] for that. */
    public val fingerprint: String? get() = (state.value as? SdkTokenState.Present)?.fingerprint

    /**
     * Saves a token; space around it does not matter. Returns at once, and a pairing window that is opened after this
     * already has the token. The result is true once it is saved, and false if it could not be. One that equals the
     * built-in token is saved like any other, and stays when the app is built without that.
     *
     * @throws IllegalArgumentException if gadgets.muse.ai cannot have issued this text.
     */
    public fun set(token: String): Deferred<Boolean> = save(SdkToken.requireValid(token))

    /**
     * Forgets the token. One that is built in ([GadgetConfig]) then counts again. The result is true once that is saved,
     * and false if it could not be.
     */
    public fun clear(): Deferred<Boolean> = save(null)

    // Undispatched, so that the store's queue has it before this returns.
    private fun save(token: String?) = scope.async(start = CoroutineStart.UNDISPATCHED) { keeper.setSdkToken(token) }
}
