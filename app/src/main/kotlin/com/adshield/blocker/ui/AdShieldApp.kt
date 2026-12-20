package com.adshield.blocker.ui

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import com.adshield.blocker.ui.apps.AppsWhitelistScreen
import com.adshield.blocker.ui.home.HomeScreen
import com.adshield.blocker.ui.logs.FilterLogsScreen
import com.adshield.blocker.ui.vpn.RegionVpnScreen

private data class NavTab(
    val label: String,
    val icon: ImageVector
)

@Composable
fun AdShieldApp() {
    val tabs = listOf(
        NavTab("Bảo vệ", Icons.Filled.Shield),
        NavTab("Vùng VPN", Icons.Filled.Public),
        NavTab("Ứng dụng", Icons.Filled.Apps),
        NavTab("Bộ lọc", Icons.Filled.Tune)
    )
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { index, tab ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Icon(imageVector = tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) }
                    )
                }
            }
        }
    ) { innerPadding ->
        val contentModifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)

        when (selectedTab) {
            0 -> HomeScreen(
                onOpenRegionTab = { selectedTab = 1 },
                onOpenStatsTab = { selectedTab = 3 },
                modifier = contentModifier
            )
            1 -> RegionVpnScreen(modifier = contentModifier)
            2 -> AppsWhitelistScreen(modifier = contentModifier)
            3 -> FilterLogsScreen(modifier = contentModifier)
        }
    }
}
