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

import android.content.ContentProvider
import android.content.ContentProviderClient
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.os.DeadObjectException
import android.os.Process
import java.io.Closeable
import kotlin.concurrent.thread

/** A store in a second process of this app, which a test can kill. [Handle] is the test's side. */
class OtherProcess : ContentProvider() {
    private val store by lazy { SealedStore.open(checkNotNull(context)) }

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val answer = Bundle()
        when (method) {
            "open" -> store
            "isTaken" -> answer.putBoolean("taken", isTaken())
            "closeSoon" -> {
                store
                thread {
                    Thread.sleep(500)
                    store.close()
                }
            }
            "write" -> store.write(checkNotNull(extras?.getByteArray("record")))
            "read" -> answer.putByteArray("record", store.read())
            "churn" -> thread { while (true) RECORDS.forEach(store::write) }
        }
        answer.putInt("pid", Process.myPid())
        return answer
    }

    private fun isTaken(): Boolean = try {
        store
        false
    } catch (_: StoreInUseException) {
        true
    }

    override fun onCreate(): Boolean = true
    override fun query(uri: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?) = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<String>?): Int = 0

    /** Unstable, so that the end of that process does not take the test's along. */
    class Handle(private val context: Context) : Closeable {
        private val client: ContentProviderClient = connect()
        val pid: Int = call("pid").getInt("pid")

        /** Right after a kill, the system may still give out the process that is gone. */
        private fun connect(): ContentProviderClient {
            repeat(100) {
                val client = context.contentResolver.acquireUnstableContentProviderClient("${context.packageName}.other")
                try {
                    client?.call("pid", null, null)?.let { return client }
                } catch (_: DeadObjectException) {
                    client?.close()
                }
                Thread.sleep(50)
            }
            error("the other process does not start")
        }

        fun call(method: String, record: ByteArray? = null): Bundle =
            checkNotNull(client.call(method, null, Bundle().apply { putByteArray("record", record) }))

        fun kill() = Process.killProcess(pid)

        override fun close() {
            kill()
            client.close()
        }
    }

    companion object {
        /** What "churn" writes in turn. */
        val RECORDS: List<ByteArray> = listOf(ByteArray(300) { 1 }, ByteArray(9000) { 2 })
    }
}
