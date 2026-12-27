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

import java.io.IOException
import java.nio.ByteBuffer
import java.security.MessageDigest

/** The record is there and will never open: damaged, not just out of reach. */
internal class DamagedRecordException : IOException("the record is damaged")

/**
 * Where the one record is kept: whole, or not at all. The bytes hold tokens in the clear, so an implementation seals
 * them. Called from one thread at a time.
 */
internal interface StateStore {
    /**
     * The record; null if this installation has none, or if it was sealed under a key that no longer exists. Any doubt
     * is an exception, never null: null starts a new install over whatever is there. [DamagedRecordException] only if
     * reading again cannot help, for the way out of that is to erase the record.
     */
    @Throws(IOException::class)
    fun read(): ByteArray?

    /** Puts [record] in place of the old one, atomically and durably. After an exception either may be there. */
    @Throws(IOException::class)
    fun write(record: ByteArray)

    /** Removes the record, readable or not. */
    @Throws(IOException::class)
    fun erase()
}

/** The device's own identity, random and not a hardware address. It survives unpairing. */
internal data class Identity(val mac: String) {
    private val suffix get() = mac.replace(":", "").takeLast(6)

    /** What a new pairing offers and stores. The id in use is the one stored in the pairing. */
    val nodeId: String get() = "gadget-$suffix"
    val deviceId: String get() = "hatch-link:$mac"
    val bleName: String get() = "MuseGadget" + suffix.uppercase()

    companion object {
        private val MAC = Regex("[0-9a-f]{2}(:[0-9a-f]{2}){5}")

        /** [random] is six random bytes, made into a unicast, locally administered address. */
        fun from(random: ByteArray): Identity {
            require(random.size == 6)
            val octets = random.map { it.toInt() and 0xff }.toMutableList()
            octets[0] = (octets[0] and 0xfc) or 0x02
            return Identity(octets.joinToString(":") { it.toString(16).padStart(2, '0') })
        }

        fun parse(mac: String): Identity? = if (MAC.matches(mac)) Identity(mac) else null
    }
}

/** Whether the gadget has an SDK token. */
public sealed class SdkTokenState {
    /** What the gadget has saved is not read yet, or cannot be read: `MuseGadget.state` tells which. */
    public data object Unknown : SdkTokenState()

    public data object Missing : SdkTokenState()

    /** [fingerprint] tells tokens apart without a character of them, as in `48 chars, sha256 1a2b3c4d`. */
    public data class Present(public val fingerprint: String) : SdkTokenState()
}

internal object SdkToken {
    /** As gadgets.muse.ai issues them: 43 characters of canonical base64url after the prefix. */
    private val FORMAT = Regex("mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")

    fun isValid(token: String): Boolean = FORMAT.matches(token)

    /** [text] without the space around it, or `IllegalArgumentException`, whose message does not show it. */
    fun requireValid(text: String): String = text.trim().also {
        require(isValid(it)) { "not an SDK token; copy it again from gadgets.muse.ai" }
    }

    /** What may be shown and logged of a token, spelled as by the Linux client. */
    fun fingerprint(token: String): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
        return "${token.length} chars, sha256 ${lowerHex(hash).take(8)}"
    }

    /** The part gadgets.muse.ai shows. It tells which token a pairing was made with; never logged. */
    fun hint(token: String?): String = if (token.isNullOrEmpty()) "none" else token.take(12)
}

/** One owner's pairing. A token rotation changes the tokens and keeps [pairingId]; a new pairing has a new one. */
internal data class SavedPairing(
    val pairingId: String,
    /** The id the tokens were issued for. */
    val nodeId: String,
    val accessToken: String,
    val refreshToken: String,
    val username: String,
    /** Empty for the default, like [noiseHost]. */
    val apiUrlV2: String,
    val noiseHost: String,
    val preferredVmId: String?,
    /** In seconds since 1970. */
    val accessTokenSavedAt: Long,
    val sdkTokenHint: String,
) {
    /** Names the refresh token in the journal without any of its characters. */
    val refreshTokenHash: String
        get() = lowerHex(MessageDigest.getInstance("SHA-256").digest(refreshToken.toByteArray())).take(32)

    override fun toString(): String = "SavedPairing"
}

/** A rotation that presented this refresh token and whose answer is not saved. */
internal data class RotationJournal(val refreshTokenHash: String, val startedAt: Long)

/** Everything the SDK keeps. */
internal data class GadgetRecord(
    val identity: Identity,
    val sdkToken: String? = null,
    val pairing: SavedPairing? = null,
    val rotation: RotationJournal? = null,
    /** The Bluetooth name to put back. */
    val adapterName: String? = null,
    /** The gadget's name that stands in its place, if that is an earlier identity's. */
    val gadgetName: String? = null,
) {
    override fun toString(): String = "GadgetRecord"

    /** The Bluetooth name that a window gave the device in place of [adapterName]. */
    val nameInItsPlace: String get() = gadgetName ?: identity.bleName

    /** Whether [other] is the pairing here, with the same refresh token. */
    fun holds(other: SavedPairing): Boolean =
        pairing?.pairingId == other.pairingId && pairing.refreshToken == other.refreshToken

    /** The bytes to store. Throws if [decode] would not give this same record back, so that no such record is saved. */
    fun encode(): ByteArray {
        val record = linkedMapOf<String, Any?>("identity" to linkedMapOf("mac" to identity.mac))
        sdkToken?.let { record["sdk_token"] = it }
        pairing?.let {
            record["pairing"] = linkedMapOf(
                "pairing_id" to it.pairingId,
                "node_id" to it.nodeId,
                "access_token" to it.accessToken,
                "refresh_token" to it.refreshToken,
                "username" to it.username,
                "api_url_v2" to it.apiUrlV2,
                "noise_host" to it.noiseHost,
                "preferred_vm_id" to it.preferredVmId,
                "access_token_saved_at" to it.accessTokenSavedAt,
                "sdk_token_hint" to it.sdkTokenHint,
            )
        }
        rotation?.let {
            record["rotation"] = linkedMapOf("refresh_token_hash" to it.refreshTokenHash, "started_at" to it.startedAt)
        }
        adapterName?.let { record["adapter_name"] = it }
        gadgetName?.let { record["gadget_name"] = it }
        val bytes = Json.write(record).toByteArray()
        if (decode(bytes) != this) throw JsonException("the record would not read back the same")
        return bytes
    }

    companion object {
        private val NODE_ID = Regex("[a-z]+-[0-9a-f]{6}")

        /**
         * The record in [bytes]. One with anything missing or malformed is refused whole, with an exception that quotes
         * nothing. A server that is not on the list is replaced by the default.
         */
        fun decode(bytes: ByteArray): GadgetRecord {
            val record = Json.parseObject(decodeUtf8(bytes))
            return GadgetRecord(
                identity = record.child("identity")?.let { Identity.parse(it.string("mac")) } ?: malformed("identity"),
                sdkToken = record.optionalString("sdk_token"),
                pairing = record.child("pairing")?.let(::pairing),
                rotation = record.child("rotation")?.let {
                    RotationJournal(it.string("refresh_token_hash"), it.seconds("started_at"))
                },
                adapterName = record.optionalString("adapter_name"),
                gadgetName = record.optionalString("gadget_name"),
            )
        }

        private fun pairing(saved: Map<String, Any?>) = SavedPairing(
            pairingId = saved.filledString("pairing_id"),
            nodeId = saved.string("node_id").takeIf(NODE_ID::matches) ?: malformed("node_id"),
            accessToken = saved.filledString("access_token"),
            refreshToken = saved.filledString("refresh_token"),
            username = saved.string("username"),
            apiUrlV2 = saved.string("api_url_v2").takeIf(ServerHosts::apiAllowed) ?: "",
            noiseHost = saved.string("noise_host").takeIf(ServerHosts::noiseAllowed) ?: "",
            preferredVmId = saved.optionalString("preferred_vm_id"),
            accessTokenSavedAt = saved.seconds("access_token_saved_at"),
            sdkTokenHint = saved.string("sdk_token_hint"),
        )

        private fun malformed(field: String): Nothing = throw JsonException("$field is missing or malformed")

        private fun Map<String, Any?>.optionalString(key: String): String? =
            this[key]?.let { it as? String ?: malformed(key) }

        private fun Map<String, Any?>.string(key: String): String = optionalString(key) ?: malformed(key)

        private fun Map<String, Any?>.filledString(key: String): String =
            string(key).also { if (it.isBlank()) malformed(key) }

        private fun Map<String, Any?>.seconds(key: String): Long =
            (this[key] as? Long)?.takeIf { it >= 0 } ?: malformed(key)

        @Suppress("UNCHECKED_CAST") // The parser makes only String keys.
        private fun Map<String, Any?>.child(key: String): Map<String, Any?>? =
            this[key]?.let { it as? Map<String, Any?> ?: malformed(key) }
    }
}

internal fun lowerHex(bytes: ByteArray): String =
    bytes.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

/** Refuses bytes that are not UTF-8, where `String(bytes)` would replace them. */
internal fun decodeUtf8(bytes: ByteArray): String =
    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
