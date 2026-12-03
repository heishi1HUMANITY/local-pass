package com.localpass.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Inventory2
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.localpass.app.R

private val Black = Color(0xFF111111)
private val Paper = Color(0xFFF4F4F4)

private val LocalPassDark = darkColorScheme(
    primary = Paper,
    onPrimary = Black,
    primaryContainer = Color(0xFF383838),
    onPrimaryContainer = Paper,
    secondary = Color(0xFFA0ACD0),
    onSecondary = Black,
    secondaryContainer = Color(0xFF2A2A2A),
    onSecondaryContainer = Paper,
    tertiary = Color(0xFFF5C88D),
    onTertiary = Color(0xFF35210C),
    tertiaryContainer = Color(0xFF382B1C),
    onTertiaryContainer = Color(0xFFFFE2BC),
    error = Color(0xFFFFB4AC),
    onError = Color(0xFF5F161B),
    errorContainer = Color(0xFF452329),
    onErrorContainer = Color(0xFFFFDAD6),
    background = Black,
    onBackground = Paper,
    surface = Color(0xFF1E1E1E),
    onSurface = Paper,
    surfaceVariant = Color(0xFF303030),
    onSurfaceVariant = Color(0xFFB8B8B8),
    outline = Color(0xFF818181),
    outlineVariant = Color(0xFF3C3C3C),
    surfaceContainerLowest = Black,
    surfaceContainerLow = Color(0xFF171717),
    surfaceContainer = Color(0xFF232323),
    surfaceContainerHigh = Color(0xFF292929),
    surfaceContainerHighest = Color(0xFF343434)
)

private val LocalPassLight = lightColorScheme(
    primary = Black,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE4E4E4),
    onPrimaryContainer = Black,
    secondary = Color(0xFF58668B),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE8E8E8),
    onSecondaryContainer = Black,
    tertiary = Color(0xFF795118),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFFE8C5),
    onTertiaryContainer = Color(0xFF462B0D),
    error = Color(0xFF9C3038),
    onError = Color.White,
    errorContainer = Color(0xFFFFDCD8),
    onErrorContainer = Color(0xFF611920),
    background = Color(0xFFF0F0F0),
    onBackground = Black,
    surface = Color.White,
    onSurface = Black,
    surfaceVariant = Color(0xFFE4E4E4),
    onSurfaceVariant = Color(0xFF555555),
    outline = Color(0xFF737373),
    outlineVariant = Color(0xFFD4D4D4),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFFAFAFA),
    surfaceContainer = Paper,
    surfaceContainerHigh = Color(0xFFECECEC),
    surfaceContainerHighest = Color(0xFFE2E2E2)
)

private fun heading(size: Int, lineHeight: Int) = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.SemiBold,
    fontSize = size.sp,
    lineHeight = lineHeight.sp,
    letterSpacing = (-0.8).sp
)

private val Wordmark = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.Bold,
    fontSize = 22.sp,
    lineHeight = 28.sp,
    letterSpacing = (-0.55).sp
)

private val LocalPassTypography = Typography(
    displaySmall = heading(37, 41),
    headlineMedium = heading(30, 35),
    headlineSmall = heading(25, 30),
    titleLarge = TextStyle(fontSize = 21.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 23.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontSize = 13.sp, lineHeight = 19.sp),
    labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.25.sp)
)

@Composable
internal fun LocalPassTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) LocalPassDark else LocalPassLight,
        typography = LocalPassTypography,
        shapes = Shapes(
            extraSmall = RoundedCornerShape(8.dp),
            small = RoundedCornerShape(10.dp),
            medium = RoundedCornerShape(16.dp),
            large = RoundedCornerShape(14.dp),
            extraLarge = RoundedCornerShape(18.dp)
        ),
        content = content
    )
}

private val destinations = listOf(
    "Vault" to Icons.Outlined.Lock,
    "Pair PC" to Icons.Outlined.QrCodeScanner,
    "Backup" to Icons.Outlined.Inventory2
)

@Composable
internal fun LocalPassScaffold(
    activeTab: Int,
    onSelectTab: (Int) -> Unit,
    content: @Composable () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    Scaffold(
        topBar = { LocalPassBrandBar(Modifier.statusBarsPadding()) },
        bottomBar = {
            Column(Modifier.background(colors.surface).navigationBarsPadding()) {
                HorizontalDivider(color = colors.outlineVariant)
                Row(
                    Modifier.align(Alignment.CenterHorizontally).widthIn(max = 560.dp)
                        .fillMaxWidth().padding(horizontal = 20.dp, vertical = 5.dp).selectableGroup(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    destinations.forEachIndexed { index, (label, icon) ->
                        val selected = index == activeTab
                        val highlight = animateColorAsState(
                            if (selected) colors.secondaryContainer else colors.surface,
                            label = "Tab selection"
                        )
                        val foreground = if (selected) colors.primary else colors.onSurfaceVariant
                        Surface(
                            modifier = Modifier.weight(1f),
                            shape = MaterialTheme.shapes.small,
                            color = highlight.value
                        ) {
                            Column(
                                modifier = Modifier.selectable(
                                    selected = selected, role = Role.Tab, onClick = { onSelectTab(index) }
                                ).heightIn(min = 54.dp).padding(horizontal = 4.dp, vertical = 6.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(3.dp, Alignment.CenterVertically)
                            ) {
                                Icon(icon, contentDescription = null, modifier = Modifier.size(20.dp), tint = foreground)
                                    Text(label, style = MaterialTheme.typography.labelMedium, color = foreground)
                            }
                        }
                    }
                }
            }
        }
    ) { insets ->
        Box(Modifier.fillMaxSize().padding(insets), contentAlignment = Alignment.TopCenter) {
            Box(Modifier.widthIn(max = 560.dp).fillMaxSize()) { content() }
        }
    }
}

@Composable
internal fun LocalPassBrandBar(modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        Row(
            modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(horizontal = 20.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Surface(shape = MaterialTheme.shapes.small, color = Color(0xFF242424)) {
                Image(painterResource(R.drawable.localpass_mark), contentDescription = null, Modifier.size(38.dp))
            }
            Text("LocalPass", style = Wordmark, color = MaterialTheme.colorScheme.onBackground)
        }
    }
}

@Composable
internal fun IconTile(icon: ImageVector) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = MaterialTheme.shapes.small, color = colors.secondaryContainer, contentColor = colors.primary) {
        Box(Modifier.size(42.dp), contentAlignment = Alignment.Center) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(22.dp))
        }
    }
}

@Composable
internal fun FeatureMark(modifier: Modifier = Modifier) {
    Image(
        painterResource(R.drawable.localpass_mark),
        contentDescription = null,
        modifier = modifier
    )
}

@Composable
internal fun FeatureSymbol(icon: ImageVector) {
    Icon(icon, contentDescription = null, modifier = Modifier.size(42.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun Panel(content: @Composable ColumnScope.() -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = colors.surface,
        border = BorderStroke(1.dp, colors.outlineVariant)
    ) {
        Column(
            Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = content
        )
    }
}

@Composable
internal fun StatusNote(message: String) {
    Surface(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer
    ) {
        Text(message, Modifier.padding(horizontal = 14.dp, vertical = 11.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun FeaturePanel(
    title: String,
    description: String,
    artwork: @Composable () -> Unit,
    status: String? = null,
    content: @Composable ColumnScope.() -> Unit = {}
) {
    MaterialTheme(colorScheme = LocalPassDark) {
        val colors = MaterialTheme.colorScheme
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.extraLarge,
            color = colors.surface,
            border = BorderStroke(1.dp, colors.outlineVariant)
        ) {
            Column(
                Modifier.padding(horizontal = 18.dp, vertical = 19.dp),
                verticalArrangement = Arrangement.spacedBy(13.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        if (status != null) {
                            Text(
                                status,
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.onSurfaceVariant
                            )
                        }
                        Text(title, style = MaterialTheme.typography.displaySmall)
                    }
                    Box(Modifier.size(62.dp), contentAlignment = Alignment.Center) { artwork() }
                }
                Text(description, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
                content()
            }
        }
    }
}
