package com.juanma0511.rootdetector.ui

import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.juanma0511.rootdetector.MainViewModel
import com.juanma0511.rootdetector.R
import com.juanma0511.rootdetector.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

@Composable
fun HwSecurityScreen(viewModel: MainViewModel) {
    val state by viewModel.hwScanState.collectAsStateWithLifecycle()
    val options by viewModel.attestationOptions.collectAsStateWithLifecycle()
    val result = state.result
    val report = result?.attestation
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    val import = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(viewModel::loadHwCertificates)
    }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pkcs7-mime")) { uri ->
        val bytes = report?.certificateBundle
        if (uri != null && bytes != null) scope.launch {
            val saved = runCatching {
                withContext(Dispatchers.IO) {
                    val stream = context.contentResolver.openOutputStream(uri) ?: error("Cannot open destination")
                    stream.use { it.write(bytes) }
                }
            }.isSuccess
            snackbar.showSnackbar(context.getString(if (saved) R.string.ka_saved else R.string.ka_save_failed))
        }
    }
    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            Modifier.widthIn(max = 960.dp).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            item { HwHeroCard(state.running, state.error, state.progress, result) { viewModel.startHwScan() } }
            item { AttestationOptionsCard(options, !state.running, viewModel::updateAttestationOptions) { viewModel.startHwScan(resetKeys = true) } }
            item {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { import.launch(arrayOf("*/*")) }, enabled = !state.running, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Outlined.FileOpen, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.ka_import))
                    }
                    OutlinedButton(onClick = { export.launch("key-attestation.p7b") }, enabled = !state.running && report != null, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Outlined.SaveAlt, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.ka_export))
                    }
                }
            }
            result?.items?.firstOrNull { it.id == "widevine_system_id" }?.let { check ->
                item { WidevineCard(check) }
            }
            if (report != null) {
                item { RevocationCard(report) }
                item { AttestationRecordCard(report) }
                report.boot?.let { boot ->
                    item { AttestationSection(stringResource(R.string.ka_boot), boot.state, initiallyExpanded = true) {
                        DetailRow(stringResource(R.string.ka_lock), stringResource(if (boot.locked) R.string.ka_locked else R.string.ka_unlocked))
                        DetailRow(stringResource(R.string.ka_boot_state), boot.state)
                        if (boot.suspiciousKey) Text(stringResource(R.string.ka_suspicious_key), color = MaterialTheme.colorScheme.error)
                        DetailRow(stringResource(R.string.ka_boot_key), boot.key)
                        boot.hash?.let { DetailRow(stringResource(R.string.ka_boot_hash), it) }
                    } }
                }
                item { TextSection(stringResource(R.string.ka_hardware), report.hardwareEnforced) }
                item { TextSection(stringResource(R.string.ka_software), report.softwareEnforced) }
                report.fullAttestation?.let { item { TextSection(stringResource(R.string.ka_full_record), it) } }
                item { Text(stringResource(R.string.ka_certificates), style = MaterialTheme.typography.titleLarge) }
                itemsIndexed(report.certificates) { index, certificate ->
                    AttestationCertificateCard(certificate, index, report.certificates.size)
                }
            } else if (result != null) {
                result.items.filterNot { it.id == "widevine_system_id" }.forEach { check -> item { TextSection(check.name, check.detail ?: check.value, initiallyExpanded = true) } }
            }
            item { Spacer(Modifier.height(8.dp)) }
        }
        SnackbarHost(snackbar, Modifier.align(Alignment.BottomCenter))
    }
}

@Composable
private fun WidevineCard(check: HwCheckItem) {
    val warning = check.status == HwCheckStatus.WARN
    val colors = MaterialTheme.colorScheme
    AttestationSection(check.name, check.value, initiallyExpanded = true, badge = {
        Surface(shape = MaterialTheme.shapes.small,
            color = if (warning) colors.tertiaryContainer else colors.surfaceContainerHigh,
            contentColor = if (warning) colors.onTertiaryContainer else colors.onSurfaceVariant) {
            Text(stringResource(if (warning) R.string.status_warn else R.string.status_info),
                Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelMedium)
        }
    }) {
        Text(check.detail.orEmpty(), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
fun HwHeroCard(running: Boolean, error: Boolean, scanProgress: Int, scanResult: HwScanResult?, onScanClick: () -> Unit) {
    val report = scanResult?.attestation
    ScanHeroCard(
        title = when {
            running -> stringResource(R.string.analyzing)
            report != null -> authorityLabel(report.authority)
            scanResult == null -> stringResource(R.string.ka_title)
            else -> stringResource(R.string.incomplete_checks)
        },
        description = when {
            running -> stringResource(R.string.complete, scanProgress)
            report != null -> stringResource(if (report.trusted) R.string.ka_chain_valid else R.string.ka_chain_untrusted)
            scanResult != null -> stringResource(R.string.hardware_result_summary, scanResult.passCount, scanResult.warnCount, scanResult.failCount, scanResult.unknownCount)
            else -> stringResource(R.string.ka_intro)
        },
        icon = when {
            error -> Icons.Outlined.ErrorOutline
            report?.trusted == true -> Icons.Outlined.VerifiedUser
            report != null -> Icons.Outlined.Info
            else -> Icons.Outlined.Key
        },
        tone = when {
            error || report?.authority == AttestationAuthority.FAILED || report?.challengeMatches == false -> ScanTone.ERROR
            report?.trusted == true -> ScanTone.COMPLETE
            scanResult != null -> ScanTone.WARNING
            else -> ScanTone.PRIMARY
        },
        running = running, progress = scanProgress, hasResult = scanResult != null, error = error,
        actionLabel = stringResource(R.string.analyze_hardware_security), onScanClick = onScanClick
    )
}

@Composable
private fun authorityLabel(authority: AttestationAuthority) = stringResource(when (authority) {
    AttestationAuthority.GOOGLE -> R.string.ka_google
    AttestationAuthority.GOOGLE_RKP -> R.string.ka_google_rkp
    AttestationAuthority.KNOX -> R.string.ka_knox
    AttestationAuthority.OEM -> R.string.ka_oem
    AttestationAuthority.AOSP -> R.string.ka_aosp
    AttestationAuthority.FAILED -> R.string.ka_invalid
    else -> R.string.ka_unknown
})

@Composable
private fun AttestationOptionsCard(options: AttestationOptions, enabled: Boolean,
                                   onChange: (AttestationOptions) -> Unit, onReset: () -> Unit) {
    val pm = LocalContext.current.packageManager
    val strongBox = Build.VERSION.SDK_INT >= 28 && pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    val attestKey = Build.VERSION.SDK_INT >= 31 && pm.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY)
    AttestationSection(stringResource(R.string.ka_options), "${options.algorithm} · ${if (options.strongBox) "StrongBox" else "TEE"}") {
        Text(stringResource(R.string.ka_algorithm), style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AttestationAlgorithm.entries.forEach { algorithm ->
                FilterChip(options.algorithm == algorithm, onClick = { onChange(options.copy(algorithm = algorithm)) },
                    enabled = enabled, label = { Text(algorithm.name) })
            }
        }
        Text(stringResource(R.string.ka_backend), style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(!options.strongBox, onClick = { onChange(options.copy(strongBox = false)) }, enabled = enabled, label = { Text("TEE") })
            FilterChip(options.strongBox, onClick = { onChange(options.copy(strongBox = true)) }, enabled = enabled && strongBox, label = { Text("StrongBox") })
        }
        OptionSwitch(stringResource(R.string.ka_app_key), stringResource(R.string.ka_app_key_help), options.useAttestationKey, enabled && attestKey) { onChange(options.copy(useAttestationKey = it)) }
        OptionSwitch(stringResource(R.string.ka_props), stringResource(R.string.ka_props_help), options.includeDeviceProperties, enabled && Build.VERSION.SDK_INT >= 31) { onChange(options.copy(includeDeviceProperties = it)) }
        OptionSwitch(stringResource(R.string.ka_online), stringResource(R.string.ka_online_help), options.refreshRevocation, enabled) { onChange(options.copy(refreshRevocation = it)) }
        TextButton(onClick = onReset, enabled = enabled) { Text(stringResource(R.string.ka_reset)) }
    }
}

@Composable
private fun OptionSwitch(title: String, description: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(headlineContent = { Text(title) }, supportingContent = { Text(description) },
        trailingContent = { Switch(checked, onChange, enabled = enabled) },
        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow))
}

@Composable
private fun RevocationCard(report: AttestationReport) {
    val source = stringResource(when (report.revocationSource) {
        "BUNDLED" -> R.string.ka_bundled
        "CACHE" -> R.string.ka_cached
        else -> R.string.ka_network
    })
    AttestationSection(stringResource(R.string.ka_revocation), source) {
        Text(source, style = MaterialTheme.typography.bodyMedium)
        report.revocationPublishedAt?.let { DetailRow(stringResource(R.string.ka_published), date(it)) }
    }
}

@Composable
private fun AttestationRecordCard(report: AttestationReport) {
    AttestationSection(stringResource(R.string.ka_record), report.securityLevel ?: stringResource(R.string.ka_no_extension), initiallyExpanded = true) {
        report.format?.let { DetailRow(stringResource(R.string.ka_format), it) }
        report.attestationVersion?.let { DetailRow(stringResource(R.string.ka_version), it) }
        report.securityLevel?.let { DetailRow(stringResource(R.string.ka_security), it) }
        report.keymasterVersion?.let { DetailRow(stringResource(R.string.ka_keymaster), it) }
        report.keymasterSecurityLevel?.let { DetailRow(stringResource(R.string.ka_keymaster_security), it) }
        report.challenge?.let { DetailRow(stringResource(R.string.ka_challenge), it) }
        Text(stringResource(when (report.challengeMatches) {
            true -> R.string.ka_challenge_ok
            false -> R.string.ka_challenge_bad
            null -> R.string.ka_imported
        }), style = MaterialTheme.typography.bodySmall)
        report.uniqueId?.let { DetailRow(stringResource(R.string.ka_unique), it) }
    }
}

@Composable
fun AttestationCertificateCard(certificate: AttestationCertificate, index: Int, count: Int) {
    val role = stringResource(when (index) { 0 -> R.string.ka_root_cert; count - 1 -> R.string.ka_leaf_cert; else -> R.string.ka_intermediate })
    AttestationSection(role, certificate.subject, badge = { CertificateStatusChip(certificate.status) }) {
        DetailRow(stringResource(R.string.ka_subject), certificate.subject)
        DetailRow(stringResource(R.string.ka_issuer), certificate.issuer)
        DetailRow(stringResource(R.string.ka_serial), certificate.serialNumber)
        DetailRow(stringResource(R.string.ka_valid_from), date(certificate.notBefore))
        DetailRow(stringResource(R.string.ka_valid_until), date(certificate.notAfter))
        DetailRow(stringResource(R.string.ka_sig_algorithm), certificate.signatureAlgorithm)
        DetailRow(stringResource(R.string.ka_public_algorithm), certificate.publicKeyAlgorithm)
        DetailRow(stringResource(R.string.ka_fingerprint), certificate.sha256Fingerprint)
        certificate.validationError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        certificate.provisioningDetails?.let { DetailRow(stringResource(R.string.ka_provisioning), it) }
        TextSection(stringResource(R.string.ka_raw_cert), certificate.details)
        certificate.attestationDetails?.let { TextSection(stringResource(R.string.ka_full_record), it) }
    }
}

@Composable
private fun CertificateStatusChip(status: AttestationCertificateStatus) {
    val colors = MaterialTheme.colorScheme
    val (container, content) = when (status) {
        AttestationCertificateStatus.VALID -> colors.primaryContainer to colors.onPrimaryContainer
        AttestationCertificateStatus.INVALID_SIGNATURE, AttestationCertificateStatus.REVOKED -> colors.errorContainer to colors.onErrorContainer
        else -> colors.secondaryContainer to colors.onSecondaryContainer
    }
    Surface(color = container, contentColor = content, shape = MaterialTheme.shapes.small) {
        Text(stringResource(when (status) {
            AttestationCertificateStatus.VALID -> R.string.ka_valid
            AttestationCertificateStatus.EXPIRED -> R.string.ka_expired
            AttestationCertificateStatus.REVOKED -> R.string.ka_revoked
            AttestationCertificateStatus.INVALID_SIGNATURE -> R.string.ka_bad_signature
            else -> R.string.ka_unchecked
        }), Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SelectionContainer { Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace) }
    }
}

@Composable
private fun TextSection(title: String, text: String?, initiallyExpanded: Boolean = false) {
    val body = text?.takeIf(String::isNotBlank) ?: stringResource(R.string.ka_empty)
    val clipboard = LocalClipboardManager.current
    AttestationSection(title, initiallyExpanded = initiallyExpanded) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            IconButton(onClick = { clipboard.setText(AnnotatedString(body)) }) { Icon(Icons.Outlined.ContentCopy, stringResource(R.string.ka_copy)) }
        }
        SelectionContainer { Text(body, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) }
    }
}

@Composable
private fun AttestationSection(title: String, subtitle: String? = null, initiallyExpanded: Boolean = false,
                               badge: (@Composable () -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
    var expanded by rememberSaveable(title) { mutableStateOf(initiallyExpanded) }
    Card(shape = MaterialTheme.shapes.extraLarge, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
        Column(Modifier.fillMaxWidth()) {
            Surface(onClick = { expanded = !expanded }, color = MaterialTheme.colorScheme.surfaceContainerLow) {
                Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text(title, style = MaterialTheme.typography.titleMedium)
                        subtitle?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis) }
                    }
                    badge?.invoke()
                    Icon(if (expanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
                }
            }
            AnimatedVisibility(expanded) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
            }
        }
    }
}

private fun date(time: Long): String = DateFormat.getDateTimeInstance().format(Date(time))
