package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.HwCheckStatus
import java.time.LocalDate

internal object HardwareSecurityPolicy {
    fun digestStatus(value: String): HwCheckStatus {
        val hex = value.trim().replace(":", "")
        if (hex.isEmpty() || hex.equals("unknown", true)) return HwCheckStatus.UNKNOWN
        if (hex.any { it.digitToIntOrNull(16) == null }) return HwCheckStatus.UNKNOWN
        if (hex.all { it == '0' }) return HwCheckStatus.WARN
        return if (hex.length in setOf(64, 128)) HwCheckStatus.PASS else HwCheckStatus.UNKNOWN
    }

    fun bootloaderStatus(locked: String, vbmetaState: String): HwCheckStatus {
        val states = listOf(locked.trim().lowercase(), vbmetaState.trim().lowercase())
        val unlocked = states.any { it == "0" || it == "unlocked" }
        val secured = states.any { it == "1" || it == "locked" }
        return when {
            unlocked && secured -> HwCheckStatus.WARN
            unlocked -> HwCheckStatus.WARN
            secured -> HwCheckStatus.PASS
            else -> HwCheckStatus.UNKNOWN
        }
    }

    fun avbStatus(version: String): HwCheckStatus {
        val parts = version.split('.')
        if (parts.size !in 2..3) return HwCheckStatus.UNKNOWN
        val numbers = parts.map { it.toIntOrNull() ?: return HwCheckStatus.UNKNOWN }
        if (numbers.any { it < 0 }) return HwCheckStatus.UNKNOWN
        return if (numbers[0] >= 2 || numbers[0] == 1 && numbers[1] >= 3) HwCheckStatus.PASS
        else HwCheckStatus.WARN
    }

    fun patchStatus(patch: String, today: LocalDate = LocalDate.now()): HwCheckStatus {
        val date = runCatching { LocalDate.parse(patch) }.getOrNull() ?: return HwCheckStatus.UNKNOWN
        return when {
            date.isAfter(today) -> HwCheckStatus.WARN
            date.isBefore(today.minusMonths(12)) -> HwCheckStatus.WARN
            else -> HwCheckStatus.PASS
        }
    }
}
