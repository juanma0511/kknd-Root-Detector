package com.juanma0511.rootdetector

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import com.juanma0511.rootdetector.ui.*

data class NavItem(
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
)

val navItems = listOf(
    NavItem(R.string.root_scan, Icons.Filled.Security, Icons.Outlined.Security),
    NavItem(R.string.hardware_security, Icons.Filled.Hardware, Icons.Outlined.Hardware),
    NavItem(R.string.settings, Icons.Filled.Settings, Icons.Outlined.Settings)
)

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val prefs = getSharedPreferences("rootdetector_prefs", Context.MODE_PRIVATE)
            var themeMode by remember {
                mutableStateOf(
                    when (prefs.getString("theme_mode", "SYSTEM")) {
                        "LIGHT" -> ThemeMode.LIGHT
                        "DARK"  -> ThemeMode.DARK
                        else    -> ThemeMode.SYSTEM
                    }
                )
            }

            RootDetectorTheme(themeMode = themeMode) {
                MainShell(
                    viewModel     = viewModel,
                    themeMode     = themeMode,
                    onThemeChange = { mode ->
                        themeMode = mode
                        prefs.edit().putString("theme_mode", mode.name).apply()
                    }
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainShell(
    viewModel: MainViewModel,
    themeMode: ThemeMode,
    onThemeChange: (ThemeMode) -> Unit
) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val titles = listOf(R.string.app_name, R.string.hardware_security, R.string.settings)

    BoxWithConstraints(Modifier.fillMaxSize()) {
        val expanded = maxWidth >= 600.dp
        Row(Modifier.fillMaxSize()) {
            if (expanded) {
                NavigationRail(Modifier.width(96.dp).fillMaxHeight()) {
                    Spacer(Modifier.weight(1f))
                    navItems.forEachIndexed { index, item ->
                        NavigationRailItem(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = { Icon(if (selectedTab == index) item.selectedIcon else item.unselectedIcon, null) },
                            label = { Text(stringResource(item.labelRes), maxLines = 2, textAlign = TextAlign.Center) }
                        )
                    }
                    Spacer(Modifier.weight(1f))
                }
            }
            Scaffold(
                modifier = Modifier.weight(1f),
                topBar = {
                    TopAppBar(title = { Text(stringResource(titles[selectedTab])) })
                },
                bottomBar = {
                    if (!expanded) {
                        NavigationBar {
                            navItems.forEachIndexed { index, item ->
                                NavigationBarItem(
                                    selected = selectedTab == index,
                                    onClick = { selectedTab = index },
                                    icon = { Icon(if (selectedTab == index) item.selectedIcon else item.unselectedIcon, null) },
                                    label = { Text(stringResource(item.labelRes), maxLines = 2) }
                                )
                            }
                        }
                    }
                }
            ) { padding ->
                Box(
                    Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding),
                    contentAlignment = Alignment.TopCenter
                ) {
                    Box(Modifier.widthIn(max = 840.dp).fillMaxSize()) {
                        when (selectedTab) {
                            0 -> RootDetectorScreen(viewModel)
                            1 -> HwSecurityScreen(viewModel)
                            else -> SettingsScreen(themeMode, onThemeChange)
                        }
                    }
                }
            }
        }
    }
}
