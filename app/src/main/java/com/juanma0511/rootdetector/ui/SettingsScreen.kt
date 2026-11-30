package com.juanma0511.rootdetector.ui

import com.juanma0511.rootdetector.R
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import coil.request.ImageRequest

data class Contributor(
    val login: String,
    val displayName: String,
    val roleRes: Int,
    val bioRes: Int?,
    val avatarUrl: String,
    val profileUrl: String
)

private val CONTRIBUTORS = listOf(
    Contributor(
        login = "juanma0511",
        displayName = "Juan Ma",
        roleRes = R.string.developer,
        bioRes = null,
        avatarUrl = "https://avatars.githubusercontent.com/u/121111348?v=4",
        profileUrl = "https://github.com/juanma0511"
    ),
    Contributor(
        login = "yasinowo",
        displayName = "yasinowo",
        roleRes = R.string.contributor,
        bioRes = R.string.aar_contribution_bio,
        avatarUrl = "https://github.com/yasinowo.png",
        profileUrl = "https://github.com/yasinowo"
    ),
    Contributor(
        login = "OukaroMF",
        displayName = "OukaroMF",
        roleRes = R.string.artist,
        bioRes = R.string.artwork_bio,
        avatarUrl = "https://avatars.githubusercontent.com/u/107784230?v=4",
        profileUrl = "https://github.com/OukaroMF"
    ),
    Contributor(
        login = "salihefee",
        displayName = "salihefee",
        roleRes = R.string.contributor,
        bioRes = R.string.descriptions_bio,
        avatarUrl = "https://avatars.githubusercontent.com/u/61908056?v=4",
        profileUrl = "https://github.com/salihefee"
    ),
    Contributor(
        login = "WaggBR",
        displayName = "WaggBR",
        roleRes = R.string.translator,
        bioRes = R.string.portuguese_translation_bio,
        avatarUrl = "https://avatars.githubusercontent.com/u/57603689?v=4",
        profileUrl = "https://github.com/WaggBR"
    ),
    Contributor(
        login = "originalFactor",
        displayName = "originalFactor",
        roleRes = R.string.contributor,
        bioRes = R.string.artwork_compatibility_bio,
        avatarUrl = "https://avatars.githubusercontent.com/u/72148355?v=4",
        profileUrl = "https://github.com/originalFactor"
    )
)

@Composable
fun SettingsScreen(
    currentTheme: ThemeMode,
    onThemeChange: (ThemeMode) -> Unit
) {
    val context = LocalContext.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {

        SettingsSection(title = stringResource(R.string.appearance)) {
            ThemeSelector(currentTheme = currentTheme, onThemeChange = onThemeChange)
        }

        SettingsSection(title = stringResource(R.string.about)) {
            CreditsCard(
                contributors = CONTRIBUTORS,
                onProfileClick = { url -> openExternalUrl(context, url) }
            )
        }

        Spacer(Modifier.height(16.dp))

        Text(
            stringResource(R.string.app_name_footer),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth(),
            textAlign = TextAlign.Center
        )
    }
}

private fun openExternalUrl(context: Context, url: String) {
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
        addCategory(Intent.CATEGORY_BROWSABLE)
        if (context !is Activity) {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
    val chooser = Intent.createChooser(intent, null).apply {
        if (context !is Activity) {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
    runCatching {
        context.startActivity(chooser)
    }
}

@Composable
fun SettingsSection(
    title: String,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            title.uppercase(java.util.Locale.getDefault()),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp)
        )
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerLow
            ),
            elevation = CardDefaults.cardElevation(0.dp)
        ) {
            Column(modifier = Modifier.padding(4.dp)) {
                content()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThemeSelector(
    currentTheme: ThemeMode,
    onThemeChange: (ThemeMode) -> Unit
) {
    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(stringResource(R.string.theme), style = MaterialTheme.typography.titleMedium)
        val modes = listOf(
            ThemeMode.SYSTEM to R.string.system,
            ThemeMode.LIGHT to R.string.light,
            ThemeMode.DARK to R.string.dark
        )
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            modes.forEachIndexed { index, (mode, label) ->
                SegmentedButton(
                    selected = currentTheme == mode,
                    onClick = { onThemeChange(mode) },
                    shape = SegmentedButtonDefaults.itemShape(index, modes.size)
                ) {
                    Text(stringResource(label))
                }
            }
        }
    }
}

@Composable
fun ContributorRow(
    contributor: Contributor,
    onProfileClick: (String) -> Unit,
    showDivider: Boolean
) {
    val context = LocalContext.current
    Column {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            AsyncImage(
                model = ImageRequest.Builder(context)
                    .data(contributor.avatarUrl)
                    .crossfade(true)
                    .build(),
                contentDescription = contributor.displayName,
                modifier = Modifier
                    .size(48.dp)
                    .clip(CircleShape)
            )

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    contributor.displayName,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    stringResource(contributor.roleRes),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Medium
                )
                contributor.bioRes?.let { bioRes ->
                    Spacer(Modifier.height(2.dp))
                    Text(
                        stringResource(bioRes),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            IconButton(
                onClick = { onProfileClick(contributor.profileUrl) },
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    Icons.Outlined.Code,
                    contentDescription = stringResource(R.string.github),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        if (showDivider) {
            HorizontalDivider(
                modifier = Modifier.padding(horizontal = 16.dp),
                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f)
            )
        }
    }
}

@Composable
fun CreditsCard(
    contributors: List<Contributor>,
    onProfileClick: (String) -> Unit
) {
    Column(modifier = Modifier.padding(vertical = 4.dp)) {
        contributors.forEachIndexed { index, contributor ->
            ContributorRow(
                contributor = contributor,
                onProfileClick = onProfileClick,
                showDivider = index < contributors.lastIndex
            )
        }

        HorizontalDivider(
            modifier = Modifier.padding(horizontal = 16.dp),
            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f)
        )

        Text(
            stringResource(R.string.built_with),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
            textAlign = TextAlign.Center,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp)
        )
    }
}
