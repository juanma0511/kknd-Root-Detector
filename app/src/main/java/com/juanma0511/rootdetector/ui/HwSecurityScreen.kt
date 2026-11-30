package com.juanma0511.rootdetector.ui

import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import com.juanma0511.rootdetector.R
import com.juanma0511.rootdetector.MainViewModel
import com.juanma0511.rootdetector.model.*

@Composable
fun HwSecurityScreen(viewModel: MainViewModel) {
    val state by viewModel.hwScanState.collectAsStateWithLifecycle()
    val scanResult = state.result

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        
        item {
            HwHeroCard(
                running = state.running,
                error = state.error,
                scanProgress = state.progress,
                scanResult = scanResult,
                onScanClick = { viewModel.startHwScan() }
            )
        }
        if (scanResult != null) {
            
            item { HwSummaryRow(scanResult) }

            val groups = HwGroup.values().filter { g ->
                scanResult.items.any { it.group == g }
            }

            groups.forEach { group ->
                item {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(top = 8.dp, bottom = 2.dp)
                    ) {
                        Icon(
                            imageVector = groupIcon(group),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            groupLabel(group),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                val groupItems = scanResult.items
                    .filter { it.group == group }
                    .sortedBy { when (it.status) {
                        HwCheckStatus.FAIL -> 0
                        HwCheckStatus.WARN -> 1
                        HwCheckStatus.UNKNOWN -> 2
                        HwCheckStatus.PASS -> 3
                    } }
                items(groupItems, key = { it.id }) { item -> HwCheckCard(item) }
            }

            item { Spacer(Modifier.height(8.dp)) }
        }
    }
}

@Composable
fun HwHeroCard(
    running: Boolean,
    error: Boolean,
    scanProgress: Int,
    scanResult: HwScanResult?,
    onScanClick: () -> Unit
) {
    ScanHeroCard(
        title = when {
            running -> stringResource(R.string.analyzing)
            scanResult == null -> stringResource(R.string.hardware_security)
            scanResult.failCount > 0 -> stringResource(R.string.critical_findings, scanResult.failCount)
            scanResult.warnCount > 0 -> stringResource(R.string.warnings_count, scanResult.warnCount)
            !scanResult.overallOk -> stringResource(R.string.incomplete_checks)
            else -> stringResource(R.string.all_checks_passed_title)
        },
        description = when {
            running -> stringResource(R.string.complete, scanProgress)
            scanResult != null -> stringResource(
                R.string.hardware_result_summary, scanResult.passCount, scanResult.warnCount,
                scanResult.failCount, scanResult.unknownCount
            )
            else -> stringResource(R.string.hardware_checks_overview)
        },
        icon = when {
            error -> Icons.Outlined.ErrorOutline
            running -> Icons.Outlined.Memory
            scanResult == null -> Icons.Outlined.Hardware
            scanResult.overallOk -> Icons.Outlined.VerifiedUser
            else -> Icons.Outlined.Info
        },
        tone = when {
            error || (scanResult?.failCount ?: 0) > 0 -> ScanTone.ERROR
            scanResult != null && !scanResult.overallOk -> ScanTone.WARNING
            scanResult != null -> ScanTone.COMPLETE
            else -> ScanTone.PRIMARY
        },
        running = running,
        progress = scanProgress,
        hasResult = scanResult != null,
        error = error,
        actionLabel = stringResource(R.string.analyze_hardware_security),
        onScanClick = onScanClick
    )
}

@Composable
fun HwSummaryRow(result: HwScanResult) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(
            stringResource(R.string.failed_summary, result.failCount),
            stringResource(R.string.warn_summary, result.warnCount),
            stringResource(R.string.pass_summary, result.passCount)
        ).forEach { label ->
            Surface(Modifier.weight(1f), shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerHigh) {
                Text(label, Modifier.padding(12.dp), style = MaterialTheme.typography.labelLarge,
                    textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable
fun HwCheckCard(item: HwCheckItem) {
    var expanded by rememberSaveable(item) { mutableStateOf(false) }
    val isDark = MaterialTheme.colorScheme.surface.luminance() < 0.5f
    
    val statusColor = when (item.status) {
        HwCheckStatus.PASS    -> passColor()
        HwCheckStatus.WARN    -> warningColor()
        HwCheckStatus.FAIL    -> hardDetectionColor()
        HwCheckStatus.UNKNOWN -> MaterialTheme.colorScheme.outline
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        ),
        elevation = CardDefaults.cardElevation(0.dp),
        onClick = { if (item.detail != null || item.expected != null) expanded = !expanded }
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(statusColor.copy(alpha = if (isDark) 0.85f else 0.65f))
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(localizedHardwareTitle(item), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                    Text(
                        item.value,
                        style = MaterialTheme.typography.bodySmall,
                        color = statusColor,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Surface(shape = RoundedCornerShape(6.dp), color = statusColor.copy(alpha = if (isDark) 0.24f else 0.15f)) {
                    Text(
                        when (item.status) {
                            HwCheckStatus.PASS    -> stringResource(R.string.pass)
                            HwCheckStatus.WARN    -> stringResource(R.string.status_warn)
                            HwCheckStatus.FAIL    -> stringResource(R.string.status_fail)
                            HwCheckStatus.UNKNOWN -> stringResource(R.string.status_info)
                        },
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = statusColor
                    )
                }
                if (item.detail != null || item.expected != null) {
                    Icon(
                        if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }

            AnimatedVisibility(visible = expanded) {
                Column(modifier = Modifier.padding(top = 10.dp)) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        localizedHardwareDescription(item),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    item.expected?.let {
                        Spacer(Modifier.height(4.dp))
                        Row {
                            Text(stringResource(R.string.expected_label), style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(it, style = MaterialTheme.typography.labelSmall,
                                color = passColor(), fontFamily = FontFamily.Monospace)
                        }
                    }
                    item.detail?.let {
                        Spacer(Modifier.height(4.dp))
                        Surface(shape = RoundedCornerShape(8.dp), color = statusColor.copy(alpha = if (isDark) 0.18f else 0.1f)) {
                            Text(
                                it,
                                modifier = Modifier.padding(8.dp),
                                style = MaterialTheme.typography.bodySmall,
                                color = statusColor,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun groupLabel(group: HwGroup) = stringResource(when (group) {
    HwGroup.KEYSTORE     -> R.string.group_keystore
    HwGroup.BOOT         -> R.string.group_verified_boot
    HwGroup.VBMETA       -> R.string.group_vbmeta
    HwGroup.SYSTEM_PROPS -> R.string.group_system_properties
})


private fun groupIcon(group: HwGroup): androidx.compose.ui.graphics.vector.ImageVector = when (group) {
    HwGroup.KEYSTORE     -> Icons.Outlined.Key
    HwGroup.BOOT         -> Icons.Outlined.VerifiedUser
    HwGroup.VBMETA       -> Icons.Outlined.Security
    HwGroup.SYSTEM_PROPS -> Icons.Outlined.Settings
}
