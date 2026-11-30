package com.juanma0511.rootdetector.ui

import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.ExperimentalFoundationApi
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import com.juanma0511.rootdetector.R
import com.juanma0511.rootdetector.MainViewModel
import com.juanma0511.rootdetector.model.*

@Composable
fun hardDetectionColor(): Color = MaterialTheme.colorScheme.error
@Composable
fun warningColor(): Color = MaterialTheme.colorScheme.tertiary
@Composable
fun passColor(): Color = MaterialTheme.colorScheme.primary

@Composable
fun RootDetectorScreen(viewModel: MainViewModel) {
    val state by viewModel.scanState.collectAsStateWithLifecycle()
    val scanResult = state.result
    var selectedSeverity by rememberSaveable { mutableStateOf<Severity?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            StatusHeroCard(
                running = state.running,
                error = state.error,
                scanProgress = state.progress,
                scanResult = scanResult,
                onScanClick = { viewModel.startScan() }
            )
        }

        if (scanResult != null) {
            item {
                SummaryRow(
                    result = scanResult,
                    selectedSeverity = selectedSeverity,
                    onSeverityClick = { severity ->
                        selectedSeverity = if (selectedSeverity == severity) null else severity
                    }
                )
            }
        }

        if (scanResult != null) {
            val filteredItems = scanResult.items.filter { item ->
                selectedSeverity == null || item.severity == selectedSeverity
            }
            val grouped = filteredItems.sortedWith(
                compareByDescending<DetectionItem> { it.detected }
                    .thenBy { it.severity.ordinal }
            )
            items(grouped, key = { it.id }) { item ->
                DetectionItemCard(item)
            }
        }
    }
}

@Composable
fun StatusHeroCard(
    running: Boolean,
    error: Boolean,
    scanProgress: Int,
    scanResult: ScanResult?,
    onScanClick: () -> Unit
) {
    val incomplete = scanResult != null &&
        (scanResult.unavailableCount > 0 || scanResult.items.isEmpty())
    ScanHeroCard(
        title = stringResource(when {
            running -> R.string.scanning
            scanResult?.isRooted == true -> R.string.root_detected
            scanResult?.isSuspicious == true -> R.string.suspicious
            incomplete -> R.string.incomplete_checks
            scanResult != null -> R.string.device_clean
            else -> R.string.ready_to_scan
        }),
        description = when {
            running -> stringResource(R.string.running_checks, scanProgress)
            scanResult?.isRooted == true -> stringResource(R.string.indicators_found, scanResult.detectedCount, scanResult.highRiskCount)
            scanResult?.isSuspicious == true -> stringResource(R.string.unconfirmed_indicators_found, scanResult.detectedCount)
            scanResult != null && scanResult.unavailableCount > 0 -> stringResource(R.string.unavailable_checks, scanResult.unavailableCount)
            scanResult != null -> stringResource(R.string.all_checks_passed, scanResult.items.size)
            else -> stringResource(R.string.tap_to_run_analysis)
        },
        icon = when {
            error -> Icons.Outlined.ErrorOutline
            running -> Icons.Outlined.Search
            scanResult?.isRooted == true -> Icons.Outlined.Warning
            scanResult?.isSuspicious == true || incomplete -> Icons.Outlined.Info
            scanResult != null -> Icons.Outlined.CheckCircle
            else -> Icons.Outlined.Shield
        },
        tone = when {
            error || scanResult?.isRooted == true -> ScanTone.ERROR
            scanResult?.isSuspicious == true || incomplete -> ScanTone.WARNING
            scanResult != null -> ScanTone.COMPLETE
            else -> ScanTone.PRIMARY
        },
        running = running,
        progress = scanProgress,
        hasResult = scanResult != null,
        error = error,
        actionLabel = stringResource(R.string.start_scan),
        onScanClick = onScanClick
    )
}

@Composable
fun SummaryRow(
    result: ScanResult,
    selectedSeverity: Severity?,
    onSeverityClick: (Severity) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        SummaryChip(
            label = "${result.highRiskCount} ${stringResource(R.string.high)}",
            color = hardDetectionColor(),
            selected = selectedSeverity == Severity.HIGH,
            modifier = Modifier.weight(1f),
            onClick = { onSeverityClick(Severity.HIGH) }
        )
        SummaryChip(
            label = "${result.warningCount} ${stringResource(R.string.warning)}",
            color = warningColor(),
            selected = selectedSeverity == Severity.WARNING,
            modifier = Modifier.weight(1f),
            onClick = { onSeverityClick(Severity.WARNING) }
        )
    }
}

@Composable
fun SummaryChip(
    label: String,
    color: Color,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(label) },
        modifier = modifier.heightIn(min = 48.dp),
        colors = FilterChipDefaults.filterChipColors(labelColor = color)
    )
}

@Composable
@OptIn(ExperimentalFoundationApi::class)
fun DetectionItemCard(item: DetectionItem) {
    var expanded by rememberSaveable(item) { mutableStateOf(false) }
    val clipboardManager = LocalClipboardManager.current
    val foundLabel = stringResource(R.string.found)
    val passLabel = stringResource(if (item.available) R.string.pass else R.string.status_info)
    val title = localizedDetectorTitle(item)
    val description = localizedDetectorDescription(item)

    val colors = MaterialTheme.colorScheme
    val (accentSurface, accentContent) = when {
        !item.available -> colors.surfaceContainerHigh to colors.onSurfaceVariant
        item.detected && item.severity == Severity.HIGH -> colors.errorContainer to colors.onErrorContainer
        item.detected -> colors.tertiaryContainer to colors.onTertiaryContainer
        else -> colors.secondaryContainer to colors.onSecondaryContainer
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(
                onClick = {
                    if (item.detected || !item.available) expanded = !expanded
                },
                onLongClick = {
                    clipboardManager.setText(AnnotatedString(buildDetectionCopyText(
                        item,
                        title = title,
                        description = description,
                        foundLabel = foundLabel,
                        passLabel = passLabel
                    )))
                }
            ),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(accentSurface),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = categoryIcon(item.category),
                        contentDescription = null,
                        tint = accentContent,
                        modifier = Modifier.size(20.dp)
                    )
                }

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        localizedDetectorTitle(item),
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.onSurface
                    )
                    Text(
                        localizedDetectorDescription(item),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = accentSurface
                        ) {
                            Text(
                                categoryLabel(item.category),
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Medium,
                                color = accentContent
                            )
                        }
                        if (item.detected) {
                            Text(
                                stringResource(R.string.hold_to_copy),
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.onSurfaceVariant
                            )
                        }
                    }
                }

                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = accentSurface
                ) {
                    Text(
                        when {
                            !item.available -> stringResource(R.string.status_info)
                            item.detected -> stringResource(R.string.found)
                            else -> stringResource(R.string.pass)
                        },
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = accentContent
                    )
                }
            }

            AnimatedVisibility(visible = expanded && (item.detected || !item.available)) {
                Column {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(10.dp))

                    if (item.detail != null) {
                        Text(
                            stringResource(R.string.detail),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.onSurfaceVariant,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            item.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurface,
                            fontFamily = FontFamily.Monospace
                        )
                        Spacer(Modifier.height(12.dp))
                    }

                }
            }
        }
    }
}

private fun categoryIcon(category: DetectionCategory): ImageVector = when (category) {
    DetectionCategory.SU_BINARIES   -> Icons.Outlined.Terminal
    DetectionCategory.ROOT_APPS     -> Icons.Outlined.Apps
    DetectionCategory.SYSTEM_PROPS  -> Icons.Outlined.Settings
    DetectionCategory.MOUNT_POINTS  -> Icons.Outlined.FolderOpen
    DetectionCategory.BUILD_TAGS    -> Icons.Outlined.Label
    DetectionCategory.BUSYBOX       -> Icons.Outlined.Code
    DetectionCategory.WRITABLE_PATHS -> Icons.Outlined.Lock
    DetectionCategory.MAGISK        -> Icons.Outlined.Security
    DetectionCategory.FRIDA         -> Icons.Outlined.BugReport
    DetectionCategory.EMULATOR      -> Icons.Outlined.PhoneAndroid
    DetectionCategory.CUSTOM_ROM    -> Icons.Outlined.Smartphone
}

@Composable
private fun categoryLabel(category: DetectionCategory): String = stringResource(when (category) {
    DetectionCategory.SU_BINARIES -> R.string.category_su
    DetectionCategory.ROOT_APPS -> R.string.category_apps
    DetectionCategory.SYSTEM_PROPS -> R.string.category_props
    DetectionCategory.MOUNT_POINTS -> R.string.category_mounts
    DetectionCategory.BUILD_TAGS -> R.string.category_build
    DetectionCategory.BUSYBOX -> R.string.category_binaries
    DetectionCategory.WRITABLE_PATHS -> R.string.category_paths
    DetectionCategory.MAGISK -> R.string.category_runtime
    DetectionCategory.FRIDA -> R.string.category_frida
    DetectionCategory.EMULATOR -> R.string.category_emulator
    DetectionCategory.CUSTOM_ROM -> R.string.category_rom
})

private fun buildDetectionCopyText(
    item: DetectionItem,
    title: String,
    description: String,
    foundLabel: String,
    passLabel: String
): String {
    val state = if (item.detected) foundLabel else passLabel
    return buildString {
        append("[${item.severity}] $title: $state")
        append('\n')
        append(description)
        if (!item.detail.isNullOrBlank()) {
            append('\n')
            append('\n')
            append(item.detail)
        }
    }
}
