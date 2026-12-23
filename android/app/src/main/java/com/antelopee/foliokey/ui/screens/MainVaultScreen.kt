package com.antelopee.foliokey.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.GridView
import androidx.compose.material.icons.outlined.ImportExport
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Menu
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material.icons.outlined.ViewAgenda
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.hapticfeedback.HapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.antelopee.foliokey.data.CardDensity
import com.antelopee.foliokey.data.OrderingUtils
import com.antelopee.foliokey.ffi.FfiDeleteFolderMode
import com.antelopee.foliokey.ffi.FfiFolderNode
import com.antelopee.foliokey.ffi.FfiOtpType
import com.antelopee.foliokey.ffi.FfiVaultEntry
import com.antelopee.foliokey.ui.components.BrandLogo
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioDropdownItem
import com.antelopee.foliokey.ui.components.FolioDropdownMenu
import com.antelopee.foliokey.ui.components.OtpEntryCard
import com.antelopee.foliokey.ui.components.gridDragReorder
import com.antelopee.foliokey.ui.components.rememberGridDragState
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.viewmodel.VaultFilter
import com.antelopee.foliokey.viewmodel.VaultUiState
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.abs

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MainVaultScreen(
    uiState: VaultUiState,
    onSelectFilter: (VaultFilter) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onSetGridColumns: (Int) -> Unit,
    onSetCardDensity: (CardDensity) -> Unit,
    onToggleGlobalMask: () -> Unit,
    onCardClick: (FfiVaultEntry) -> Unit,
    onClearFocus: () -> Unit,
    onDismissToast: () -> Unit,
    onToggleCardReveal: (String) -> Unit,
    onCopyCode: (uuid: String, code: String, isNextCode: Boolean) -> Unit,
    onToggleFavorite: (String) -> Unit,
    onIncrementHotp: (String) -> Unit,
    onSwapVisibleEntries: (visibleSnapshot: List<String>, fromIndex: Int, toIndex: Int) -> Unit,
    onCommitEntryOrder: () -> Unit,
    onDiscardEntryOrder: () -> Unit,
    onCommitSiblingFolderOrder: (parentPath: String, orderedSiblingPaths: List<String>) -> Unit,
    onAddEntry: () -> Unit,
    onOpenQrScannerForAdd: () -> Unit,
    onSubmitPastedUri: (String) -> Unit,
    onEditEntry: (FfiVaultEntry) -> Unit,
    onExportEntryQr: (FfiVaultEntry) -> Unit,
    onDeleteEntry: (String) -> Unit,
    onRenameFolder: (oldPrefix: String, newPrefix: String) -> Unit,
    onDeleteFolder: (prefix: String, mode: FfiDeleteFolderMode) -> Unit,
    onOpenLanSync: () -> Unit,
    onOpenAegisTransfer: () -> Unit,
    onOpenSettings: () -> Unit,
    onLockVault: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val clipboardManager = LocalClipboardManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val gridState = rememberLazyGridState()
    val dragState = rememberGridDragState()
    val searchFocusRequester = remember { FocusRequester() }

    val configuration = LocalConfiguration.current
    val effectiveColumns = uiState.settings.gridColumns.coerceIn(1, 3)
    val drawerWidth = (configuration.screenWidthDp.dp * 0.60f).coerceIn(224.dp, 256.dp)

    var searchExpanded by rememberSaveable { mutableStateOf(uiState.searchQuery.isNotEmpty()) }
    var layoutMenuExpanded by remember { mutableStateOf(false) }
    var fabMenuExpanded by remember { mutableStateOf(false) }
    var showPasteUriDialog by remember { mutableStateOf(false) }
    var pasteUriInput by remember { mutableStateOf("") }
    var pendingDeleteEntry by remember { mutableStateOf<FfiVaultEntry?>(null) }
    var renamingFolderPath by remember { mutableStateOf<String?>(null) }
    var renameFolderInput by remember { mutableStateOf("") }
    var deletingFolderPath by remember { mutableStateOf<String?>(null) }
    var draggingFolderPath by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(uiState.searchQuery) {
        if (uiState.searchQuery.isNotEmpty() && !searchExpanded) {
            searchExpanded = true
        }
    }

    // 4-layer priority BackHandler: Drawer -> FAB Arc Menu -> Focused Card -> Search Bar.
    BackHandler(enabled = drawerState.isOpen || fabMenuExpanded || uiState.focusedUuid != null || searchExpanded) {
        when {
            drawerState.isOpen -> scope.launch { drawerState.close() }
            fabMenuExpanded -> fabMenuExpanded = false
            uiState.focusedUuid != null -> onClearFocus()
            searchExpanded -> {
                keyboardController?.hide()
                searchExpanded = false
                onSearchQueryChange("")
            }
        }
    }

    LaunchedEffect(drawerState.isOpen, drawerState.targetValue) {
        if (drawerState.isOpen || drawerState.targetValue == DrawerValue.Open) {
            fabMenuExpanded = false
            onClearFocus()
            onDismissToast()
            keyboardController?.hide()
        }
    }

    LaunchedEffect(gridState.isScrollInProgress) {
        if (gridState.isScrollInProgress) {
            fabMenuExpanded = false
            onClearFocus()
        }
    }

    LaunchedEffect(searchExpanded) {
        if (searchExpanded) {
            fabMenuExpanded = false
            onClearFocus()
            onDismissToast()
            searchFocusRequester.requestFocus()
        }
    }

    // Split 1Hz integer second clock from 60fps Canvas frame clock.
    val lifecycleOwner = LocalLifecycleOwner.current
    val currentSec = remember { mutableLongStateOf(System.currentTimeMillis() / 1_000L) }
    val frameTimeMs = remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            launch {
                while (isActive) {
                    val nowMs = System.currentTimeMillis()
                    currentSec.longValue = nowMs / 1_000L
                    delay((1_000L - (nowMs % 1_000L) + 15L).coerceIn(50L, 1_015L))
                }
            }
            while (isActive) {
                withFrameMillis {
                    frameTimeMs.longValue = System.currentTimeMillis()
                }
            }
        }
    }

    val activeEntryOrder = uiState.inMemoryEntryOrder ?: uiState.settings.entryOrder
    val orderedEntries = remember(uiState.entries, activeEntryOrder) {
        OrderingUtils.applyEntryOrder(uiState.entries, activeEntryOrder)
    }

    val filteredEntries = remember(orderedEntries, uiState.activeFilter, uiState.searchQuery) {
        val byFilter = when (val filter = uiState.activeFilter) {
            VaultFilter.All -> orderedEntries
            VaultFilter.Favorites -> orderedEntries.filter { it.favorite }
            VaultFilter.Unfiled -> orderedEntries.filter { it.groups.isEmpty() }
            is VaultFilter.Folder -> orderedEntries.filter { entry ->
                entry.groups.any { g ->
                    val norm = g.trim().trim('/')
                    norm == filter.path || norm.startsWith("${filter.path}/")
                }
            }
        }
        val query = uiState.searchQuery.trim().lowercase()
        if (query.isEmpty()) {
            byFilter
        } else {
            byFilter.filter { entry ->
                entry.issuer.lowercase().contains(query) ||
                    entry.name.lowercase().contains(query) ||
                    entry.note.lowercase().contains(query) ||
                    entry.groups.any { it.lowercase().contains(query) }
            }
        }
    }

    val activeFolderOrder = uiState.inMemoryFolderOrder ?: uiState.settings.folderOrder
    val orderedRoots = remember(uiState.folderTree, activeFolderOrder) {
        OrderingUtils.applyFolderOrder(
            uiState.folderTree?.roots.orEmpty(),
            "",
            activeFolderOrder,
        )
    }

    val expandedFolders = remember { mutableStateMapOf<String, Boolean>() }

    val drawerItemColors = NavigationDrawerItemDefaults.colors(
        selectedContainerColor = fk.accent.copy(alpha = 0.12f),
        selectedIconColor = fk.accent,
        selectedTextColor = fk.accent,
        selectedBadgeColor = fk.accent,
        unselectedContainerColor = Color.Transparent,
        unselectedIconColor = fk.textSecondary,
        unselectedTextColor = fk.textPrimary,
        unselectedBadgeColor = fk.textSecondary,
    )

    ModalNavigationDrawer(
        drawerState = drawerState,
        gesturesEnabled = draggingFolderPath == null,
        drawerContent = {
            ModalDrawerSheet(
                drawerContainerColor = fk.sidebar,
                modifier = Modifier.width(drawerWidth),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 12.dp),
                ) {
                    BrandLogo(size = 32.dp)
                    Spacer(modifier = Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "FolioKey",
                            color = fk.textPrimary,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "${uiState.folderTree?.totalEntries ?: uiState.entries.size} 个安全条目",
                            color = fk.textSecondary,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                HorizontalDivider(color = fk.border)

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState(), enabled = draggingFolderPath == null)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    val tree = uiState.folderTree
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "全部账号",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = uiState.activeFilter is VaultFilter.All,
                        onClick = {
                            onSelectFilter(VaultFilter.All)
                            scope.launch { drawerState.close() }
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.Key,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        badge = {
                            Text(
                                text = (tree?.totalEntries ?: uiState.entries.size.toUInt()).toString(),
                                fontSize = 12.sp,
                            )
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                    HorizontalDivider(
                        color = fk.border,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "收藏",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = uiState.activeFilter is VaultFilter.Favorites,
                        onClick = {
                            onSelectFilter(VaultFilter.Favorites)
                            scope.launch { drawerState.close() }
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.StarOutline,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        badge = {
                            Text(
                                text = (tree?.favoriteCount ?: uiState.entries.count { it.favorite }.toUInt()).toString(),
                                fontSize = 12.sp,
                            )
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                    HorizontalDivider(
                        color = fk.border,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "未分组",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = uiState.activeFilter is VaultFilter.Unfiled,
                        onClick = {
                            onSelectFilter(VaultFilter.Unfiled)
                            scope.launch { drawerState.close() }
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.FolderOpen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        badge = {
                            Text(
                                text = (tree?.unfiledCount ?: uiState.entries.count { it.groups.isEmpty() }.toUInt()).toString(),
                                fontSize = 12.sp,
                            )
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )

                    if (orderedRoots.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "目录",
                            color = fk.textMuted,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 2.dp),
                        )
                        SiblingFolderGroup(
                            nodes = orderedRoots,
                            parentPath = "",
                            depth = 0,
                            activeFilter = uiState.activeFilter,
                            expandedMap = expandedFolders,
                            draggingFolderPath = draggingFolderPath,
                            haptic = haptic,
                            onSetDraggingFolder = { path ->
                                if (path != null) {
                                    onClearFocus()
                                    onDismissToast()
                                }
                                draggingFolderPath = path
                            },
                            onCommitSiblingOrder = onCommitSiblingFolderOrder,
                            onSelectFolder = { path ->
                                onSelectFilter(VaultFilter.Folder(path))
                                scope.launch { drawerState.close() }
                            },
                            onRenameFolder = { path ->
                                renamingFolderPath = path
                                renameFolderInput = path
                            },
                            onDeleteFolder = { path ->
                                deletingFolderPath = path
                            },
                        )
                    }
                }

                HorizontalDivider(color = fk.border)
                Column(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "局域网同步",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = false,
                        onClick = {
                            scope.launch { drawerState.close() }
                            onOpenLanSync()
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.Sync,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        badge = {
                            if (uiState.trustedPeers.isNotEmpty()) {
                                Text(
                                    text = uiState.trustedPeers.size.toString(),
                                    fontSize = 12.sp,
                                )
                            }
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                    HorizontalDivider(
                        color = fk.border,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "导入 / 导出",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = false,
                        onClick = {
                            scope.launch { drawerState.close() }
                            onOpenAegisTransfer()
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.ImportExport,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                    HorizontalDivider(
                        color = fk.border,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "设置",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = false,
                        onClick = {
                            scope.launch { drawerState.close() }
                            onOpenSettings()
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.Settings,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        badge = {
                            if (uiState.hasAvailableUpdate) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(fk.accent),
                                )
                            }
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                    HorizontalDivider(
                        color = fk.border,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                    NavigationDrawerItem(
                        label = {
                            Text(
                                text = "立即锁定",
                                color = fk.danger,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        selected = false,
                        onClick = {
                            scope.launch { drawerState.close() }
                            onLockVault()
                        },
                        icon = {
                            Icon(
                                Icons.Outlined.Lock,
                                contentDescription = null,
                                tint = fk.danger,
                                modifier = Modifier.size(18.dp),
                            )
                        },
                        colors = drawerItemColors,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.height(44.dp),
                    )
                }
            }
        },
    ) {
        Box(modifier = Modifier.fillMaxSize()) {
            Scaffold(
                containerColor = fk.canvas,
                topBar = {
                AnimatedContent(
                    targetState = searchExpanded,
                    transitionSpec = {
                        (fadeIn(tween(200)) + scaleIn(tween(200), initialScale = 0.96f)) togetherWith
                            fadeOut(tween(150))
                    },
                    label = "topBarSearchSwap",
                ) { isSearchMode ->
                    if (isSearchMode) {
                        TopAppBar(
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = fk.canvas,
                                titleContentColor = fk.textPrimary,
                            ),
                            navigationIcon = {
                                IconButton(
                                    onClick = {
                                        keyboardController?.hide()
                                        searchExpanded = false
                                        onSearchQueryChange("")
                                    },
                                ) {
                                    Icon(
                                        Icons.AutoMirrored.Outlined.ArrowBack,
                                        contentDescription = "退出搜索",
                                    )
                                }
                            },
                            title = {
                                Surface(
                                    color = fk.input,
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(end = 12.dp)
                                        .height(38.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(horizontal = 14.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Search,
                                            contentDescription = null,
                                            tint = fk.textMuted,
                                            modifier = Modifier.size(17.dp),
                                        )
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Box(
                                            contentAlignment = Alignment.CenterStart,
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            if (uiState.searchQuery.isEmpty()) {
                                                Text(
                                                    text = "搜索账号或分组…",
                                                    color = fk.textMuted,
                                                    fontSize = 14.sp,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                            BasicTextField(
                                                value = uiState.searchQuery,
                                                onValueChange = onSearchQueryChange,
                                                singleLine = true,
                                                cursorBrush = SolidColor(fk.accent),
                                                textStyle = TextStyle(
                                                    color = fk.textPrimary,
                                                    fontSize = 14.sp,
                                                ),
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .focusRequester(searchFocusRequester),
                                            )
                                        }
                                        if (uiState.searchQuery.isNotEmpty()) {
                                            IconButton(
                                                onClick = { onSearchQueryChange("") },
                                                modifier = Modifier.size(24.dp),
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Outlined.Close,
                                                    contentDescription = "清空搜索",
                                                    tint = fk.textMuted,
                                                    modifier = Modifier.size(16.dp),
                                                )
                                            }
                                        }
                                    }
                                }
                            },
                        )
                    } else {
                        TopAppBar(
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = fk.canvas,
                                titleContentColor = fk.textPrimary,
                            ),
                            navigationIcon = {
                                    IconButton(
                                    onClick = {
                                        onDismissToast()
                                        keyboardController?.hide()
                                        scope.launch { drawerState.open() }
                                    },
                                ) {
                                    Box {
                                        Icon(Icons.Outlined.Menu, contentDescription = "打开目录菜单")
                                        if (uiState.hasAvailableUpdate) {
                                            Box(
                                                modifier = Modifier
                                                    .align(Alignment.TopEnd)
                                                    .size(7.dp)
                                                    .clip(CircleShape)
                                                    .background(fk.accent),
                                            )
                                        }
                                    }
                                }
                            },
                            title = {
                                val titleText = when (val f = uiState.activeFilter) {
                                    VaultFilter.All -> "全部账号"
                                    VaultFilter.Favorites -> "收藏账号"
                                    VaultFilter.Unfiled -> "未分组"
                                    is VaultFilter.Folder -> f.path
                                }
                                Text(
                                    text = titleText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            },
                            actions = {
                                IconButton(
                                    onClick = {
                                        onDismissToast()
                                        searchExpanded = true
                                    },
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Search,
                                        contentDescription = "搜索账号",
                                    )
                                }
                                Box {
                                    IconButton(
                                        onClick = {
                                            onClearFocus()
                                            layoutMenuExpanded = true
                                        },
                                    ) {
                                        Icon(
                                            imageVector = if (effectiveColumns >= 2) {
                                                Icons.Outlined.GridView
                                            } else {
                                                Icons.Outlined.ViewAgenda
                                            },
                                            contentDescription = "切换视图布局",
                                        )
                                    }
                                    FolioDropdownMenu(
                                        expanded = layoutMenuExpanded,
                                        onDismissRequest = { layoutMenuExpanded = false },
                                    ) {
                                        Text(
                                            text = "列数",
                                            color = fk.textMuted,
                                            fontSize = 11.sp,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                                        )
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 10.dp),
                                        ) {
                                            listOf(1, 2, 3).forEach { cols ->
                                                val selected = effectiveColumns == cols
                                                LayoutChipButton(
                                                    label = "${cols}列",
                                                    selected = selected,
                                                    onClick = { onSetGridColumns(cols) },
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                        }
                                        HorizontalDivider(
                                            color = fk.border,
                                            modifier = Modifier.padding(vertical = 6.dp),
                                        )
                                        Text(
                                            text = "卡片密度",
                                            color = fk.textMuted,
                                            fontSize = 11.sp,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp),
                                        )
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 10.dp, vertical = 4.dp),
                                        ) {
                                            CardDensity.entries.forEach { density ->
                                                val selected = uiState.settings.cardDensity == density
                                                LayoutChipButton(
                                                    label = density.label,
                                                    selected = selected,
                                                    onClick = { onSetCardDensity(density) },
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                        }
                                    }
                                }
                                IconButton(onClick = onToggleGlobalMask) {
                                    Icon(
                                        imageVector = if (uiState.globalMasked) {
                                            Icons.Outlined.VisibilityOff
                                        } else {
                                            Icons.Outlined.Visibility
                                        },
                                        contentDescription = if (uiState.globalMasked) "显示全部验证码" else "隐藏全部验证码",
                                    )
                                }
                            },
                        )
                    }
                }
            },
        ) { innerPadding ->
            Box(modifier = Modifier.fillMaxSize()) {
                if (filteredEntries.isEmpty()) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                            .padding(24.dp),
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            if (uiState.entries.isEmpty()) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .size(56.dp)
                                        .clip(RoundedCornerShape(16.dp))
                                        .background(fk.accent.copy(alpha = if (fk.isDark) 0.16f else 0.10f)),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Key,
                                        contentDescription = null,
                                        tint = fk.accent,
                                        modifier = Modifier.size(28.dp),
                                    )
                                }
                                Spacer(modifier = Modifier.height(14.dp))
                            }
                            Text(
                                text = if (uiState.entries.isEmpty()) "保险库暂无两步验证账号" else "没有匹配的账号",
                                color = fk.textPrimary,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = if (uiState.entries.isEmpty()) {
                                    "扫码添加首个账号，或从 Aegis / 桌面端快速导入"
                                } else {
                                    "尝试调整搜索关键词或切换目录"
                                },
                                color = fk.textSecondary,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (uiState.entries.isEmpty()) {
                                Spacer(modifier = Modifier.height(18.dp))
                                Button(
                                    onClick = onOpenQrScannerForAdd,
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = fk.accent,
                                        contentColor = Color.White,
                                    ),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.height(44.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.QrCodeScanner,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("扫码添加")
                                }
                                Spacer(modifier = Modifier.height(10.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    OutlinedButton(
                                        onClick = onOpenAegisTransfer,
                                        shape = RoundedCornerShape(10.dp),
                                        border = BorderStroke(1.dp, fk.border),
                                    ) {
                                        Text("导入备份")
                                    }
                                    OutlinedButton(
                                        onClick = onOpenLanSync,
                                        shape = RoundedCornerShape(10.dp),
                                        border = BorderStroke(1.dp, fk.border),
                                    ) {
                                        Text("局域网同步")
                                    }
                                }
                            } else if (uiState.searchQuery.isNotBlank()) {
                                Spacer(modifier = Modifier.height(14.dp))
                                OutlinedButton(
                                    onClick = { onSearchQueryChange("") },
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, fk.border),
                                ) {
                                    Text("清空搜索")
                                }
                            }
                        }
                    }
                } else {
                    val horizontalPadding = if (effectiveColumns >= 3) 10.dp else 12.dp
                    val horizontalGap = if (effectiveColumns >= 3) 6.dp else 8.dp
                    val verticalGap = when (uiState.settings.cardDensity) {
                        CardDensity.MINIMAL -> if (effectiveColumns >= 2) 5.dp else 4.dp
                        CardDensity.COMPACT -> 6.dp
                        CardDensity.STANDARD -> if (effectiveColumns >= 3) 6.dp else 8.dp
                    }

                    val frameTimeProvider = remember { { frameTimeMs.longValue } }
                    val dragOffsetXProvider = remember(dragState) { { dragState.dragOffsetX } }
                    val dragOffsetYProvider = remember(dragState) { { dragState.dragOffsetY } }

                    val dragEnabled = uiState.searchQuery.isBlank() && filteredEntries.size > 1
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(top = innerPadding.calculateTopPadding())
                            .gridDragReorder(
                                enabled = dragEnabled,
                                gridState = gridState,
                                dragState = dragState,
                                visibleEntries = filteredEntries,
                                haptic = haptic,
                                scope = scope,
                                onDragStart = {
                                    fabMenuExpanded = false
                                    onClearFocus()
                                    onDismissToast()
                                },
                                onSwap = onSwapVisibleEntries,
                                onDragEnd = onCommitEntryOrder,
                                onDragCancel = onDiscardEntryOrder,
                            ),
                    ) {
                        LazyVerticalGrid(
                            state = gridState,
                            columns = GridCells.Fixed(effectiveColumns),
                            contentPadding = PaddingValues(
                                start = horizontalPadding,
                                end = horizontalPadding,
                                top = 6.dp,
                                bottom = innerPadding.calculateBottomPadding() + 96.dp,
                            ),
                            horizontalArrangement = Arrangement.spacedBy(horizontalGap),
                            verticalArrangement = Arrangement.spacedBy(verticalGap),
                            modifier = Modifier.fillMaxSize(),
                        ) {
                            items(
                                items = filteredEntries,
                                key = { it.uuid },
                            ) { entry ->
                                val isFocused = uiState.focusedUuid == entry.uuid
                                val isMasked = uiState.globalMasked && entry.uuid !in uiState.revealedUuids && !isFocused
                                val isDragging = dragState.draggingUuid == entry.uuid

                                val itemModifier = if (isDragging) {
                                    Modifier
                                } else {
                                    Modifier.animateItem(
                                        fadeInSpec = null,
                                        fadeOutSpec = null,
                                        placementSpec = spring(stiffness = Spring.StiffnessMediumLow),
                                    )
                                }

                                val latestEntry by rememberUpdatedState(entry)
                                val uuid = entry.uuid
                                val itemOnCardClick = remember(uuid) { { onCardClick(latestEntry) } }
                                val itemOnCopyNextCode = remember(uuid) {
                                    { nextCode: String -> onCopyCode(uuid, nextCode, true) }
                                }
                                val itemOnToggleReveal = remember(uuid) { { onToggleCardReveal(uuid) } }
                                val itemOnToggleFavorite = remember(uuid) { { onToggleFavorite(uuid) } }
                                val itemOnIncrementHotp = remember(uuid) { { onIncrementHotp(uuid) } }
                                val itemOnEdit = remember(uuid) {
                                    {
                                        onClearFocus()
                                        onDismissToast()
                                        onEditEntry(latestEntry)
                                    }
                                }
                                val itemOnExportQr = remember(uuid) { { onExportEntryQr(latestEntry) } }
                                val itemOnDelete = remember(uuid) {
                                    {
                                        onClearFocus()
                                        onDismissToast()
                                        pendingDeleteEntry = latestEntry
                                    }
                                }

                                OtpEntryCard(
                                    entry = entry,
                                    snapshot = uiState.otps[uuid],
                                    isMasked = isMasked,
                                    globalMasked = uiState.globalMasked,
                                    isFocused = isFocused,
                                    hasActiveFocus = uiState.focusedUuid != null,
                                    nextOtpMode = uiState.settings.nextOtpMode,
                                    nextOtpThresholdSecs = uiState.settings.nextOtpThresholdSecs,
                                    gridColumns = effectiveColumns,
                                    cardDensity = uiState.settings.cardDensity,
                                    justCopied = uiState.lastCopiedUuid == uuid,
                                    copiedPulseSeq = uiState.copiedPulseSeq,
                                    isDragging = isDragging,
                                    dragOffsetXProvider = dragOffsetXProvider,
                                    dragOffsetYProvider = dragOffsetYProvider,
                                    currentSec = if (entry.otpType == FfiOtpType.HOTP || entry.otpType == FfiOtpType.OTHER) 0L else currentSec.longValue,
                                    frameTimeMsProvider = frameTimeProvider,
                                    onCardClick = itemOnCardClick,
                                    onCopyNextCode = itemOnCopyNextCode,
                                    onToggleReveal = itemOnToggleReveal,
                                    onToggleFavorite = itemOnToggleFavorite,
                                    onIncrementHotp = itemOnIncrementHotp,
                                    onEdit = itemOnEdit,
                                    onExportQr = itemOnExportQr,
                                    onDelete = itemOnDelete,
                                    modifier = itemModifier,
                                )
                            }
                        }
                    }
                }
            }
        }

            // Fullscreen scrim + quarter-arc expandable FAB menu overlay above Scaffold.
            val arcProgress by animateFloatAsState(
                targetValue = if (fabMenuExpanded) 1f else 0f,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioMediumBouncy,
                    stiffness = Spring.StiffnessMedium,
                ),
                label = "fabArcProgress",
            )

            if (fabMenuExpanded) {
                val scrimMaxAlpha = if (fk.isDark) 0.48f else 0.28f
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .zIndex(24f)
                        .background(Color.Black.copy(alpha = scrimMaxAlpha * arcProgress.coerceIn(0f, 1f)))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            onClick = { fabMenuExpanded = false },
                        ),
                )
            }

            Box(
                contentAlignment = Alignment.BottomEnd,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .navigationBarsPadding()
                    .padding(end = 16.dp, bottom = 16.dp)
                    .zIndex(25f),
            ) {
                if (arcProgress > 0.02f) {
                    val density = LocalDensity.current
                    // Spacious curved arc offsets relative to BottomEnd FAB anchor.
                    val scanOffsetY = with(density) { -126.dp.toPx() }
                    val pasteOffsetX = with(density) { -46.dp.toPx() }
                    val pasteOffsetY = with(density) { -68.dp.toPx() }
                    val manualOffsetX = with(density) { -80.dp.toPx() }
                    val manualOffsetY = with(density) { -8.dp.toPx() }

                    FabArcActionPill(
                        label = "扫码添加",
                        icon = Icons.Outlined.QrCodeScanner,
                        accentColor = fk.accent,
                        isDark = fk.isDark,
                        cardColor = fk.modal,
                        textColor = fk.textPrimary,
                        borderColor = fk.border,
                        progress = arcProgress,
                        offsetX = 0f,
                        offsetY = scanOffsetY * arcProgress,
                        onClick = {
                            fabMenuExpanded = false
                            onClearFocus()
                            onDismissToast()
                            onOpenQrScannerForAdd()
                        },
                    )

                    FabArcActionPill(
                        label = "粘贴链接",
                        icon = Icons.Outlined.ContentPaste,
                        accentColor = fk.accent,
                        isDark = fk.isDark,
                        cardColor = fk.modal,
                        textColor = fk.textPrimary,
                        borderColor = fk.border,
                        progress = arcProgress,
                        offsetX = pasteOffsetX * arcProgress,
                        offsetY = pasteOffsetY * arcProgress,
                        onClick = {
                            fabMenuExpanded = false
                            onClearFocus()
                            onDismissToast()
                            pasteUriInput = ""
                            showPasteUriDialog = true
                        },
                    )

                    FabArcActionPill(
                        label = "手动录入",
                        icon = Icons.Outlined.Edit,
                        accentColor = fk.accent,
                        isDark = fk.isDark,
                        cardColor = fk.modal,
                        textColor = fk.textPrimary,
                        borderColor = fk.border,
                        progress = arcProgress,
                        offsetX = manualOffsetX * arcProgress,
                        offsetY = manualOffsetY * arcProgress,
                        onClick = {
                            fabMenuExpanded = false
                            onClearFocus()
                            onDismissToast()
                            onAddEntry()
                        },
                    )
                }

                FloatingActionButton(
                    onClick = {
                        val next = !fabMenuExpanded
                        if (next) {
                            onClearFocus()
                            onDismissToast()
                            keyboardController?.hide()
                        }
                        fabMenuExpanded = next
                    },
                    containerColor = fk.accent,
                    contentColor = Color.White,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Add,
                        contentDescription = if (fabMenuExpanded) "收起添加菜单" else "新增账号",
                        modifier = Modifier.graphicsLayer {
                            rotationZ = 45f * arcProgress
                        },
                    )
                }
            }
        }
    }

    if (showPasteUriDialog) {
        FolioDialog(
            title = "粘贴导入或配对链接",
            flagSecureEnabled = uiState.settings.flagSecureEnabled,
            onDismissRequest = {
                pasteUriInput = ""
                showPasteUriDialog = false
            },
            confirmText = "解析导入",
            confirmEnabled = pasteUriInput.isNotBlank(),
            onConfirm = {
                val trimmed = pasteUriInput.trim()
                pasteUriInput = ""
                showPasteUriDialog = false
                onSubmitPastedUri(trimmed)
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "支持粘贴验证器导入链接或电脑端配对链接：",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = pasteUriInput,
                    onValueChange = { pasteUriInput = it },
                    label = { Text("输入或粘贴链接") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(
                    onClick = {
                        val clip = clipboardManager.getText()?.text
                        if (!clip.isNullOrBlank()) {
                            pasteUriInput = clip.trim()
                        }
                    },
                    modifier = Modifier.align(Alignment.End),
                ) {
                    Text("从剪贴板填入")
                }
            }
        }
    }

    pendingDeleteEntry?.let { target ->
        val label = target.issuer.ifBlank { target.name.ifBlank { target.uuid } }
        FolioDialog(
            title = "删除账号",
            flagSecureEnabled = uiState.settings.flagSecureEnabled,
            onDismissRequest = { pendingDeleteEntry = null },
            confirmText = "确认删除",
            confirmDestructive = true,
            onConfirm = {
                onDeleteEntry(target.uuid)
                pendingDeleteEntry = null
            },
        ) {
            Text(
                text = "确定要删除「$label」吗？删除后将无法在此设备恢复。",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }

    renamingFolderPath?.let { oldPath ->
        FolioDialog(
            title = "重命名目录",
            flagSecureEnabled = uiState.settings.flagSecureEnabled,
            onDismissRequest = { renamingFolderPath = null },
            confirmText = "保存",
            confirmEnabled = renameFolderInput.isNotBlank(),
            onConfirm = {
                onRenameFolder(oldPath, renameFolderInput)
                renamingFolderPath = null
            },
        ) {
            OutlinedTextField(
                value = renameFolderInput,
                onValueChange = { renameFolderInput = it },
                label = { Text("新目录路径") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    deletingFolderPath?.let { folderPath ->
        FolioDialog(
            title = "删除目录「$folderPath」",
            flagSecureEnabled = uiState.settings.flagSecureEnabled,
            onDismissRequest = { deletingFolderPath = null },
            customActions = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Surface(
                        onClick = {
                            onDeleteFolder(folderPath, FfiDeleteFolderMode.MOVE_TO_UNFILED)
                            deletingFolderPath = null
                        },
                        color = fk.accent.copy(alpha = if (fk.isDark) 0.16f else 0.10f),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "仅删目录，账号移入未分组",
                            color = fk.accent,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        )
                    }
                    Surface(
                        onClick = {
                            onDeleteFolder(folderPath, FfiDeleteFolderMode.DELETE_ENTRIES)
                            deletingFolderPath = null
                        },
                        color = fk.danger.copy(alpha = if (fk.isDark) 0.16f else 0.10f),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "连同所属账号永久删除",
                            color = fk.danger,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        )
                    }
                    Row(
                        horizontalArrangement = Arrangement.End,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        TextButton(
                            onClick = { deletingFolderPath = null },
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text("取消", color = fk.textSecondary)
                        }
                    }
                }
            },
        ) {
            Text(
                text = "请选择对目录下现有账号的处理方式：",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
private fun LayoutChipButton(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val fk = LocalFolioKeyColors.current
    Surface(
        onClick = onClick,
        color = if (selected) fk.accent.copy(alpha = 0.14f) else fk.input,
        shape = RoundedCornerShape(8.dp),
        modifier = modifier.height(30.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (selected) {
                    Icon(
                        imageVector = Icons.Outlined.Check,
                        contentDescription = null,
                        tint = fk.accent,
                        modifier = Modifier.size(12.dp),
                    )
                    Spacer(modifier = Modifier.width(2.dp))
                }
                Text(
                    text = label,
                    color = if (selected) fk.accent else fk.textPrimary,
                    fontSize = 11.5.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                    maxLines = 1,
                )
            }
        }
    }
}

private class SiblingSlideState {
    var visualOffsetPx by mutableFloatStateOf(0f)
    var job: Job? = null
}

@Composable
private fun SiblingFolderGroup(
    nodes: List<FfiFolderNode>,
    parentPath: String,
    depth: Int,
    activeFilter: VaultFilter,
    expandedMap: MutableMap<String, Boolean>,
    draggingFolderPath: String?,
    haptic: HapticFeedback,
    onSetDraggingFolder: (String?) -> Unit,
    onCommitSiblingOrder: (parentPath: String, orderedSiblingPaths: List<String>) -> Unit,
    onSelectFolder: (String) -> Unit,
    onRenameFolder: (String) -> Unit,
    onDeleteFolder: (String) -> Unit,
) {
    var localNodes by remember { mutableStateOf(nodes) }
    var activePath by remember { mutableStateOf<String?>(null) }
    var visualTranslationY by remember { mutableFloatStateOf(0f) }
    var collapsedBeforeDrag by remember { mutableStateOf<Pair<String, Boolean>?>(null) }

    val latestNodes by rememberUpdatedState(nodes)
    val latestLocalNodes by rememberUpdatedState(localNodes)
    val latestParentPath by rememberUpdatedState(parentPath)
    val slotHeights = remember { mutableMapOf<String, Float>() }
    val headerHeights = remember { mutableMapOf<String, Float>() }
    val slideStates = remember { mutableMapOf<String, SiblingSlideState>() }
    val animScope = rememberCoroutineScope()
    val defaultRowHeightPx = with(LocalDensity.current) { 42.dp.toPx() }
    val shadowPx = with(LocalDensity.current) { 6.dp.toPx() }
    val folderRowShape = remember { RoundedCornerShape(10.dp) }

    LaunchedEffect(nodes) {
        val validPaths = nodes.mapTo(HashSet(nodes.size * 2)) { it.fullPath }
        slotHeights.keys.retainAll(validPaths)
        headerHeights.keys.retainAll(validPaths)
        val staleSlides = slideStates.keys.filterNot { it in validPaths }
        staleSlides.forEach { key ->
            slideStates.remove(key)?.job?.cancel()
        }
        if (activePath == null) {
            localNodes = nodes
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = if (depth > 0) 12.dp else 0.dp)
            .pointerInput(parentPath) {
                var pointerY = 0f
                var frozenHeights: Map<String, Float> = emptyMap()

                fun computePureSlots(
                    list: List<FfiFolderNode>,
                    heights: Map<String, Float>,
                ): List<Pair<Float, Float>> {
                    val out = ArrayList<Pair<Float, Float>>(list.size)
                    var y = 0f
                    for (node in list) {
                        val h = heights[node.fullPath] ?: defaultRowHeightPx
                        out.add(y to (y + h))
                        y += h
                    }
                    return out
                }

                detectDragGesturesAfterLongPress(
                    onDragStart = { startOffset ->
                        val snapshot = latestLocalNodes
                        if (snapshot.size <= 1) return@detectDragGesturesAfterLongPress

                        var cursorY = 0f
                        var hitNode: FfiFolderNode? = null
                        for (node in snapshot) {
                            val totalH = slotHeights[node.fullPath] ?: defaultRowHeightPx
                            val headerH = headerHeights[node.fullPath] ?: defaultRowHeightPx
                            if (startOffset.y >= cursorY && startOffset.y <= cursorY + headerH) {
                                hitNode = node
                                break
                            }
                            cursorY += totalH
                        }
                        val target = hitNode ?: return@detectDragGesturesAfterLongPress

                        slideStates.values.forEach { st ->
                            st.job?.cancel()
                            st.job = null
                            st.visualOffsetPx = 0f
                        }

                        val wasExpanded = expandedMap[target.fullPath] ?: true
                        if (target.children.isNotEmpty() && wasExpanded) {
                            collapsedBeforeDrag = target.fullPath to true
                            expandedMap[target.fullPath] = false
                        }

                        val frozen = HashMap<String, Float>(snapshot.size * 2)
                        for (node in snapshot) {
                            frozen[node.fullPath] = if (node.fullPath == target.fullPath) {
                                headerHeights[node.fullPath] ?: defaultRowHeightPx
                            } else {
                                slotHeights[node.fullPath] ?: defaultRowHeightPx
                            }
                        }
                        frozenHeights = frozen
                        pointerY = startOffset.y
                        activePath = target.fullPath
                        visualTranslationY = 0f
                        onSetDraggingFolder(target.fullPath)
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    },
                    onDrag = { change, dragAmount ->
                        val dragging = activePath ?: return@detectDragGesturesAfterLongPress
                        change.consume()
                        pointerY += dragAmount.y

                        val currentList = latestLocalNodes
                        val slots = computePureSlots(currentList, frozenHeights)
                        if (slots.isEmpty()) return@detectDragGesturesAfterLongPress

                        val totalPureHeight = slots.last().second
                        val curIdx = currentList.indexOfFirst { it.fullPath == dragging }
                        if (curIdx < 0) return@detectDragGesturesAfterLongPress

                        val clampedPointerY = pointerY.coerceIn(0f, totalPureHeight)
                        val (curTop, curBottom) = slots[curIdx]
                        val curHeight = (curBottom - curTop).coerceAtLeast(1f)
                        val toIdx = slots.indexOfFirst { (top, bottom) ->
                            clampedPointerY >= top && clampedPointerY <= bottom
                        }

                        var swappedSlots: List<Pair<Float, Float>>? = null
                        var swappedIndex = curIdx
                        if (toIdx >= 0 && toIdx != curIdx) {
                            val (toTop, toBottom) = slots[toIdx]
                            val thresholdHalf = kotlin.math.min(curHeight, (toBottom - toTop).coerceAtLeast(1f)) * 0.5f
                            val crossedThreshold = if (toIdx > curIdx) {
                                clampedPointerY >= toBottom - thresholdHalf
                            } else {
                                clampedPointerY <= toTop + thresholdHalf
                            }
                            if (crossedThreshold) {
                                val updated = currentList.toMutableList()
                                val moved = updated.removeAt(curIdx)
                                updated.add(toIdx, moved)

                                val newSlots = computePureSlots(updated, frozenHeights)
                                val oldTopByPath = HashMap<String, Float>(currentList.size * 2)
                                currentList.forEachIndexed { idx, item ->
                                    oldTopByPath[item.fullPath] = slots[idx].first
                                }

                                updated.forEachIndexed { idx, item ->
                                    if (item.fullPath != dragging) {
                                        val oldTop = oldTopByPath[item.fullPath] ?: return@forEachIndexed
                                        val newTop = newSlots[idx].first
                                        val delta = oldTop - newTop
                                        if (abs(delta) > 0.5f) {
                                            val st = slideStates.getOrPut(item.fullPath) { SiblingSlideState() }
                                            st.job?.cancel()
                                            val startOffset = st.visualOffsetPx + delta
                                            st.visualOffsetPx = startOffset
                                            st.job = animScope.launch {
                                                Animatable(startOffset).animateTo(
                                                    targetValue = 0f,
                                                    animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
                                                ) {
                                                    st.visualOffsetPx = value
                                                }
                                            }
                                        }
                                    }
                                }

                                localNodes = updated
                                swappedSlots = newSlots
                                swappedIndex = toIdx
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            }
                        }

                        val activeSlots = swappedSlots ?: slots
                        val (finalTop, finalBottom) = activeSlots[swappedIndex]
                        val finalCenterY = (finalTop + finalBottom) / 2f
                        visualTranslationY = (clampedPointerY - finalCenterY)
                            .coerceIn(-finalTop, (totalPureHeight - finalBottom).coerceAtLeast(-finalTop))
                    },
                    onDragEnd = {
                        val droppedPath = activePath
                        val residualY = visualTranslationY
                        val finalPaths = latestLocalNodes.map { it.fullPath }
                        val committedChanged = droppedPath != null && finalPaths != latestNodes.map { it.fullPath }

                        val prev = collapsedBeforeDrag
                        if (prev != null) {
                            expandedMap[prev.first] = prev.second
                            collapsedBeforeDrag = null
                        }

                        activePath = null
                        visualTranslationY = 0f
                        onSetDraggingFolder(null)

                        if (droppedPath != null && abs(residualY) > 0.5f) {
                            val st = slideStates.getOrPut(droppedPath) { SiblingSlideState() }
                            st.job?.cancel()
                            val startOffset = st.visualOffsetPx + residualY
                            st.visualOffsetPx = startOffset
                            st.job = animScope.launch {
                                Animatable(startOffset).animateTo(
                                    targetValue = 0f,
                                    animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
                                ) {
                                    st.visualOffsetPx = value
                                }
                            }
                        }

                        if (committedChanged) {
                            onCommitSiblingOrder(latestParentPath, finalPaths)
                        }
                    },
                    onDragCancel = {
                        val prev = collapsedBeforeDrag
                        if (prev != null) {
                            expandedMap[prev.first] = prev.second
                            collapsedBeforeDrag = null
                        }
                        slideStates.values.forEach { st ->
                            st.job?.cancel()
                            st.job = null
                            st.visualOffsetPx = 0f
                        }
                        activePath = null
                        visualTranslationY = 0f
                        localNodes = latestNodes
                        onSetDraggingFolder(null)
                    },
                )
            },
    ) {
        localNodes.forEach { node ->
            key(node.fullPath) {
                val isDraggingThis = activePath == node.fullPath
                val hasChildren = node.children.isNotEmpty()
                val expanded = expandedMap[node.fullPath] ?: true
                val selected = activeFilter is VaultFilter.Folder && activeFilter.path == node.fullPath
                val slideState = slideStates.getOrPut(node.fullPath) { SiblingSlideState() }

                // Untransformed outer slot container measures pure layout height without graphicsLayer skew.
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .zIndex(if (isDraggingThis) 10f else 0f)
                        .onGloballyPositioned { coords ->
                            slotHeights[node.fullPath] = coords.size.height.toFloat()
                        },
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .graphicsLayer {
                                translationY = if (isDraggingThis) 0f else slideState.visualOffsetPx
                            },
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .onGloballyPositioned { coords ->
                                    headerHeights[node.fullPath] = coords.size.height.toFloat()
                                },
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .graphicsLayer {
                                        translationY = if (isDraggingThis) visualTranslationY else 0f
                                        scaleX = if (isDraggingThis) 1.02f else 1f
                                        scaleY = if (isDraggingThis) 1.02f else 1f
                                        shadowElevation = if (isDraggingThis) shadowPx else 0f
                                        shape = folderRowShape
                                        clip = true
                                    },
                            ) {
                                FolderRowItem(
                                    node = node,
                                    selected = selected,
                                    expanded = expanded,
                                    hasChildren = hasChildren,
                                    isDragging = isDraggingThis || draggingFolderPath == node.fullPath,
                                    shape = folderRowShape,
                                    onToggleExpand = { expandedMap[node.fullPath] = !expanded },
                                    onSelect = { onSelectFolder(node.fullPath) },
                                    onRename = { onRenameFolder(node.fullPath) },
                                    onDelete = { onDeleteFolder(node.fullPath) },
                                )
                            }
                        }

                        if (hasChildren && expanded && !isDraggingThis) {
                            SiblingFolderGroup(
                                nodes = node.children,
                                parentPath = node.fullPath,
                                depth = depth + 1,
                                activeFilter = activeFilter,
                                expandedMap = expandedMap,
                                draggingFolderPath = draggingFolderPath,
                                haptic = haptic,
                                onSetDraggingFolder = onSetDraggingFolder,
                                onCommitSiblingOrder = onCommitSiblingOrder,
                                onSelectFolder = onSelectFolder,
                                onRenameFolder = onRenameFolder,
                                onDeleteFolder = onDeleteFolder,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FolderRowItem(
    node: FfiFolderNode,
    selected: Boolean,
    expanded: Boolean,
    hasChildren: Boolean,
    isDragging: Boolean,
    shape: Shape,
    onToggleExpand: () -> Unit,
    onSelect: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    var menuOpen by remember { mutableStateOf(false) }
    val dragBg = fk.accent
        .copy(alpha = if (fk.isDark) 0.22f else 0.10f)
        .compositeOver(fk.card)

    Surface(
        onClick = onSelect,
        color = when {
            isDragging -> dragBg
            selected -> fk.accent.copy(alpha = 0.12f)
            else -> Color.Transparent
        },
        shape = shape,
        border = if (isDragging) BorderStroke(1.dp, fk.accent) else null,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        modifier = Modifier
            .fillMaxWidth()
            .height(42.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxSize()
                .padding(start = 4.dp, end = 2.dp),
        ) {
            if (hasChildren) {
                IconButton(
                    onClick = onToggleExpand,
                    modifier = Modifier.size(22.dp),
                ) {
                    Icon(
                        imageVector = if (expanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = if (expanded) "折叠" else "展开",
                        tint = if (selected) fk.accent else fk.textSecondary,
                        modifier = Modifier.size(15.dp),
                    )
                }
            } else {
                Spacer(modifier = Modifier.width(22.dp))
            }

            Icon(
                imageVector = Icons.Outlined.Folder,
                contentDescription = null,
                tint = if (selected) fk.accent else fk.textSecondary,
                modifier = Modifier.size(16.dp),
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = node.name,
                color = if (selected) fk.accent else fk.textPrimary,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text(
                text = node.totalCount.toString(),
                color = if (selected) fk.accent else fk.textMuted,
                fontSize = 11.sp,
                modifier = Modifier.padding(start = 4.dp, end = 2.dp),
            )
            Box {
                IconButton(
                    onClick = { menuOpen = true },
                    modifier = Modifier.size(32.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.MoreVert,
                        contentDescription = "目录操作",
                        tint = if (selected) fk.accent else fk.textMuted,
                        modifier = Modifier.size(16.dp),
                    )
                }
                FolioDropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                ) {
                    FolioDropdownItem(
                        text = "重命名目录",
                        icon = Icons.Outlined.Edit,
                        onClick = {
                            menuOpen = false
                            onRename()
                        },
                    )
                    FolioDropdownItem(
                        text = "删除目录",
                        icon = Icons.Outlined.Delete,
                        textColor = fk.danger,
                        iconTint = fk.danger,
                        onClick = {
                            menuOpen = false
                            onDelete()
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun FabArcActionPill(
    label: String,
    icon: ImageVector,
    accentColor: Color,
    isDark: Boolean,
    cardColor: Color,
    textColor: Color,
    borderColor: Color,
    progress: Float,
    offsetX: Float,
    offsetY: Float,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        color = cardColor,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 6.dp,
        tonalElevation = 0.dp,
        modifier = Modifier.graphicsLayer {
            translationX = offsetX
            translationY = offsetY
            val clamped = progress.coerceIn(0f, 1f)
            alpha = clamped
            val scale = 0.72f + 0.28f * clamped
            scaleX = scale
            scaleY = scale
        },
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(start = 8.dp, end = 13.dp, top = 7.dp, bottom = 7.dp),
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(26.dp)
                    .clip(CircleShape)
                    .background(accentColor.copy(alpha = if (isDark) 0.18f else 0.12f)),
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(15.dp),
                )
            }
            Spacer(modifier = Modifier.width(7.dp))
            Text(
                text = label,
                color = textColor,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                softWrap = false,
            )
        }
    }
}
