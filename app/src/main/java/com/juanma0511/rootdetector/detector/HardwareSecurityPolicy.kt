package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.CheckStatus
import java.time.LocalDate

internal object HardwareSecurityPolicy {
    fun digestStatus(value: String): CheckStatus {
        val hex = value.trim().replace(":", "")
        if (hex.isEmpty() || hex.equals("unknown", true)) return CheckStatus.UNKNOWN
        if (hex.any { it.digitToIntOrNull(16) == null }) return CheckStatus.UNKNOWN
        if (hex.all { it == '0' }) return CheckStatus.WARN
        return if (hex.length in setOf(64, 128)) CheckStatus.PASS else CheckStatus.UNKNOWN
    }

    fun bootloaderStatus(locked: String, vbmetaState: String): CheckStatus {
        val states = listOf(locked.trim().lowercase(), vbmetaState.trim().lowercase())
        val unlocked = states.any { it == "0" || it == "unlocked" }
        val secured = states.any { it == "1" || it == "locked" }
        return when {
            unlocked && secured -> CheckStatus.WARN
            unlocked -> CheckStatus.WARN
            secured -> CheckStatus.PASS
            else -> CheckStatus.UNKNOWN
        }
    }

    fun avbStatus(version: String): CheckStatus {
        val parts = version.split('.')
        if (parts.size !in 2..3) return CheckStatus.UNKNOWN
        val numbers = parts.map { it.toIntOrNull() ?: return CheckStatus.UNKNOWN }
        if (numbers.any { it < 0 }) return CheckStatus.UNKNOWN
        return if (numbers[0] >= 2 || numbers[0] == 1 && numbers[1] >= 3) CheckStatus.PASS
        else CheckStatus.WARN
    }

    fun patchStatus(patch: String, today: LocalDate = LocalDate.now()): CheckStatus {
        val date = runCatching { LocalDate.parse(patch) }.getOrNull() ?: return CheckStatus.UNKNOWN
        return when {
            date.isAfter(today) -> CheckStatus.WARN
            date.isBefore(today.minusMonths(12)) -> CheckStatus.WARN
            else -> CheckStatus.PASS
        }
    }
}
