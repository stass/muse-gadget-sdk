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

import java.time.DateTimeException
import java.time.LocalDateTime
import java.time.ZoneOffset

/** The Retry-After header (RFC 9110). */
internal object RetryAfter {
    const val MAX_SECONDS = 86_400L

    /** 2024-01-01: a clock before this has not been set. */
    private const val CLOCK_SET_AFTER = 1_704_067_200L

    private const val TIME = "(\\d{1,2}):(\\d{2}):(\\d{2})"
    private val DATE =
        Regex("(?:[A-Za-z]+, *)?(\\d{1,2})[ -]([A-Za-z]{3})[ -](\\d{4}|\\d{2}) $TIME(?: (GMT|UTC|[+-]\\d{4}))?")

    /** The obsolete form of C's asctime, which is in GMT. */
    private val ASCTIME = Regex("[A-Za-z]{3} ([A-Za-z]{3}) +(\\d{1,2}) $TIME (\\d{4})")
    private val MONTHS = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")

    /**
     * Seconds to wait, at most a day; null for no header or one that says nothing. A date is counted from the
     * response's own [date], and only without one from this device's clock, [now].
     */
    fun seconds(value: String?, date: String?, now: Long): Long? {
        val text = value?.trim().orEmpty()
        if (text.isEmpty()) return null
        if (text.all { it in '0'..'9' }) {
            val digits = text.trimStart('0').ifEmpty { "0" }
            return if (digits.length > 6) MAX_SECONDS else minOf(digits.toLong(), MAX_SECONDS)
        }
        val at = httpDate(text) ?: return null
        val from = date?.let { httpDate(it.trim()) } ?: now.takeIf { it >= CLOCK_SET_AFTER } ?: return null
        return (at - from).coerceIn(0, MAX_SECONDS)
    }

    private fun httpDate(text: String): Long? {
        DATE.matchEntire(text)?.let {
            val (day, month, year, hour, minute, second, zone) = it.destructured
            return time(year, month, day, hour, minute, second)?.minus(offsetSeconds(zone))
        }
        ASCTIME.matchEntire(text)?.let {
            val (month, day, hour, minute, second, year) = it.destructured
            return time(year, month, day, hour, minute, second)
        }
        return null
    }

    private fun time(
        year: String, month: String, day: String, hour: String, minute: String, second: String,
    ): Long? = try {
        // Two digits, in the obsolete RFC 850 form: from 1969 to 2068.
        val fullYear = year.toInt().let { if (year.length == 4) it else if (it < 69) 2000 + it else 1900 + it }
        LocalDateTime.of(
            fullYear, MONTHS.indexOf(month.lowercase()) + 1, day.toInt(), hour.toInt(), minute.toInt(), second.toInt(),
        ).toEpochSecond(ZoneOffset.UTC)
    } catch (_: DateTimeException) {
        null
    }

    private fun offsetSeconds(zone: String): Long {
        if (zone.length != 5) return 0
        val seconds = zone.substring(1, 3).toLong() * 3600 + zone.substring(3).toLong() * 60
        return if (zone[0] == '-') -seconds else seconds
    }
}
