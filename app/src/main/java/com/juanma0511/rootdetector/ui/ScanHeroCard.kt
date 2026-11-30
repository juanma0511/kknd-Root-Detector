package com.juanma0511.rootdetector.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.juanma0511.rootdetector.R

internal enum class ScanTone { PRIMARY, ERROR, WARNING, COMPLETE }

/** Shared scan presentation; status text and icon always accompany color. */
@Composable
internal fun ScanHeroCard(
    title: String,
    description: String,
    icon: ImageVector,
    tone: ScanTone,
    running: Boolean,
    progress: Int,
    hasResult: Boolean,
    error: Boolean,
    actionLabel: String,
    onScanClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val (container, content) = when (tone) {
        ScanTone.PRIMARY -> colors.primaryContainer to colors.onPrimaryContainer
        ScanTone.ERROR -> colors.errorContainer to colors.onErrorContainer
        ScanTone.WARNING -> colors.tertiaryContainer to colors.onTertiaryContainer
        ScanTone.COMPLETE -> colors.secondaryContainer to colors.onSecondaryContainer
    }
    Card(
        Modifier.fillMaxWidth().animateContentSize(),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = container, contentColor = content)
    ) {
        Column(
            Modifier.fillMaxWidth().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Surface(shape = MaterialTheme.shapes.extraLarge, color = content.copy(alpha = 0.08f)) {
                Icon(icon, null, Modifier.padding(20.dp).size(40.dp), tint = content)
            }
            Text(
                if (error) stringResource(R.string.scan_failed_title) else title,
                style = MaterialTheme.typography.headlineMedium,
                textAlign = TextAlign.Center,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
            )
            Text(
                if (error) stringResource(R.string.scan_failed_description) else description,
                style = MaterialTheme.typography.bodyLarge,
                textAlign = TextAlign.Center
            )
            if (running) {
                LinearProgressIndicator(
                    progress = { progress / 100f },
                    modifier = Modifier.fillMaxWidth(),
                    color = content,
                    trackColor = content.copy(alpha = 0.12f)
                )
                Text(stringResource(R.string.complete, progress), style = MaterialTheme.typography.labelLarge)
            } else {
                Button(onClick = onScanClick, modifier = Modifier.widthIn(max = 360.dp).fillMaxWidth().heightIn(min = 56.dp)) {
                    Icon(if (hasResult || error) Icons.Filled.Refresh else Icons.Outlined.PlayArrow, null)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (error) stringResource(R.string.retry_scan)
                        else if (hasResult) stringResource(R.string.scan_again)
                        else actionLabel,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }
}
