package com.antelopee.foliokey.ui.sheets

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import com.antelopee.foliokey.ffi.FfiEntryInput
import com.antelopee.foliokey.ffi.FfiOtpType
import com.antelopee.foliokey.ffi.FfiVaultEntry
import com.antelopee.foliokey.ui.components.FolioSegmentedControl
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun EntryEditorSheet(
    editingEntry: FfiVaultEntry?,
    initialPrefill: FfiEntryInput? = null,
    suggestedFolders: List<String>,
    defaultFolder: String?,
    flagSecureEnabled: Boolean,
    isBusy: Boolean,
    onParseOtpauthUri: suspend (String) -> Result<FfiEntryInput>,
    onSave: (editingUuid: String?, input: FfiEntryInput) -> Unit,
    onDismiss: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isEditing = editingEntry != null
    val isOtherTypeEditing = editingEntry?.otpType == FfiOtpType.OTHER
    val sourceInput = if (editingEntry == null) initialPrefill else null

    var otpauthUri by remember(editingEntry, initialPrefill) { mutableStateOf("") }
    var otpType by remember(editingEntry, initialPrefill) {
        val candidate = editingEntry?.otpType ?: sourceInput?.otpType ?: FfiOtpType.TOTP
        mutableStateOf(
            if (editingEntry == null && candidate == FfiOtpType.OTHER) FfiOtpType.TOTP else candidate,
        )
    }
    var issuer by remember(editingEntry, initialPrefill) {
        mutableStateOf(editingEntry?.issuer ?: sourceInput?.issuer.orEmpty())
    }
    var name by remember(editingEntry, initialPrefill) {
        mutableStateOf(editingEntry?.name ?: sourceInput?.name.orEmpty())
    }
    var secret by remember(editingEntry, initialPrefill) {
        mutableStateOf(if (editingEntry != null) "" else sourceInput?.secret.orEmpty())
    }
    var showSecret by remember(editingEntry, initialPrefill) { mutableStateOf(false) }
    var note by remember(editingEntry, initialPrefill) {
        mutableStateOf(editingEntry?.note ?: sourceInput?.note.orEmpty())
    }
    val selectedGroups = remember(editingEntry, initialPrefill, defaultFolder) {
        mutableStateListOf<String>().apply {
            when {
                editingEntry != null -> addAll(editingEntry.groups)
                sourceInput != null && sourceInput.groups.isNotEmpty() -> addAll(sourceInput.groups)
                !defaultFolder.isNullOrBlank() -> add(defaultFolder)
            }
        }
    }
    var newGroupInput by remember(editingEntry, initialPrefill) { mutableStateOf("") }

    var showAdvanced by remember(editingEntry, initialPrefill) { mutableStateOf(false) }
    var digitsText by remember(editingEntry, initialPrefill) {
        mutableStateOf((editingEntry?.digits ?: sourceInput?.digits ?: 6u).toString())
    }
    var periodText by remember(editingEntry, initialPrefill) {
        mutableStateOf(
            ((editingEntry?.period ?: sourceInput?.period ?: 30u).takeIf { it > 0u } ?: 30u).toString(),
        )
    }
    var counterText by remember(editingEntry, initialPrefill) {
        mutableStateOf((editingEntry?.counter ?: sourceInput?.counter ?: 0uL).toString())
    }
    var algorithm by remember(editingEntry, initialPrefill) {
        val rawAlgo = editingEntry?.algorithm ?: sourceInput?.algorithm
        mutableStateOf(rawAlgo?.ifBlank { "SHA1" } ?: "SHA1")
    }
    var errorMsg by remember(editingEntry, initialPrefill) { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            otpauthUri = ""
            secret = ""
            showSecret = false
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = fk.card,
        contentColor = fk.textPrimary,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        properties = ModalBottomSheetProperties(
            securePolicy = if (flagSecureEnabled) {
                SecureFlagPolicy.SecureOn
            } else {
                SecureFlagPolicy.SecureOff
            },
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
        ) {
            Text(
                text = if (isEditing) "编辑账号" else "新增 2FA 账号",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )

            if (!isEditing) {
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    OutlinedTextField(
                        value = otpauthUri,
                        onValueChange = {
                            otpauthUri = it
                            errorMsg = null
                        },
                        label = { Text("粘贴导入链接快速填充") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                onParseOtpauthUri(otpauthUri).onSuccess { parsed ->
                                    if (parsed.otpType == FfiOtpType.OTHER) {
                                        errorMsg = "暂不支持创建非标准 OTP 类型账号"
                                        return@onSuccess
                                    }
                                    otpType = parsed.otpType
                                    issuer = parsed.issuer
                                    name = parsed.name
                                    secret = parsed.secret.orEmpty()
                                    note = parsed.note
                                    parsed.digits?.let { digitsText = it.toString() }
                                    parsed.period?.let { periodText = it.toString() }
                                    parsed.counter?.let { counterText = it.toString() }
                                    parsed.algorithm?.let { algorithm = it }
                                    errorMsg = null
                                }.onFailure {
                                    errorMsg = "无法解析该导入链接，请检查格式是否正确"
                                }
                            }
                        },
                        enabled = otpauthUri.isNotBlank() && !isBusy,
                    ) {
                        Text("解析")
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            if (isOtherTypeEditing) {
                Surface(
                    color = fk.input,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "非标准 OTP 类型（只读）：仅可修改发行商、账号名、备注与所属目录，原始密钥与算法参数将完整保留。",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    )
                }
            } else {
                FolioSegmentedControl(
                    items = listOf(
                        FfiOtpType.TOTP to "时间码 (TOTP)",
                        FfiOtpType.HOTP to "计数码 (HOTP)",
                        FfiOtpType.STEAM to "Steam",
                    ),
                    selectedValue = otpType,
                    onSelect = { type ->
                        otpType = type
                        if (type == FfiOtpType.STEAM && digitsText == "6") {
                            digitsText = "5"
                        } else if (type != FfiOtpType.STEAM && digitsText == "5") {
                            digitsText = "6"
                        }
                    },
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            OutlinedTextField(
                value = issuer,
                onValueChange = {
                    issuer = it
                    errorMsg = null
                },
                label = { Text("发行商（如 GitHub、Google）") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(modifier = Modifier.height(10.dp))

            OutlinedTextField(
                value = name,
                onValueChange = {
                    name = it
                    errorMsg = null
                },
                label = { Text("账号名 / 邮箱") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            if (!isOtherTypeEditing) {
                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = secret,
                    onValueChange = {
                        secret = it
                        errorMsg = null
                    },
                    label = {
                        Text(if (isEditing) "密钥（留空保留原密钥）" else "密钥（Secret）")
                    },
                    singleLine = true,
                    visualTransformation = if (showSecret) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(onClick = { showSecret = !showSecret }) {
                            Icon(
                                imageVector = if (showSecret) {
                                    Icons.Outlined.VisibilityOff
                                } else {
                                    Icons.Outlined.Visibility
                                },
                                contentDescription = if (showSecret) "隐藏密钥" else "显示密钥",
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Text(
                text = "所属目录",
                color = fk.textSecondary,
                style = MaterialTheme.typography.labelLarge,
            )
            Spacer(modifier = Modifier.height(6.dp))

            if (selectedGroups.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    selectedGroups.forEach { group ->
                        InputChip(
                            selected = true,
                            onClick = { selectedGroups.remove(group) },
                            label = { Text(group) },
                            trailingIcon = {
                                Icon(Icons.Outlined.Close, contentDescription = "移除目录")
                            },
                        )
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
            }

            val remainingSuggestions = suggestedFolders.filter { it !in selectedGroups }
            if (remainingSuggestions.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    remainingSuggestions.forEach { folder ->
                        FilterChip(
                            selected = false,
                            onClick = { selectedGroups.add(folder) },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Outlined.Add,
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                            },
                            label = {
                                Text(
                                    text = folder,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                OutlinedTextField(
                    value = newGroupInput,
                    onValueChange = { newGroupInput = it },
                    label = { Text("添加目录（支持多级路径如 工作/Git）") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                IconButton(
                    onClick = {
                        val normalized = newGroupInput.trim().trim('/')
                        if (normalized.isNotEmpty() && normalized !in selectedGroups) {
                            selectedGroups.add(normalized)
                        }
                        newGroupInput = ""
                    },
                    enabled = newGroupInput.isNotBlank(),
                ) {
                    Icon(Icons.Outlined.Add, contentDescription = "添加目录")
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            OutlinedTextField(
                value = note,
                onValueChange = { note = it },
                label = { Text("备注（可选）") },
                maxLines = 3,
                modifier = Modifier.fillMaxWidth(),
            )

            if (!isOtherTypeEditing) {
                Spacer(modifier = Modifier.height(6.dp))

                TextButton(
                    onClick = { showAdvanced = !showAdvanced },
                    modifier = Modifier.align(Alignment.Start),
                ) {
                    Icon(
                        imageVector = if (showAdvanced) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("高级算法参数")
                }

                AnimatedVisibility(visible = showAdvanced) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            OutlinedTextField(
                                value = digitsText,
                                onValueChange = { digitsText = it.filter(Char::isDigit) },
                                label = { Text("位数") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            if (otpType == FfiOtpType.HOTP) {
                                OutlinedTextField(
                                    value = counterText,
                                    onValueChange = { counterText = it.filter(Char::isDigit) },
                                    label = { Text("初始计数") },
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            } else {
                                OutlinedTextField(
                                    value = periodText,
                                    onValueChange = { periodText = it.filter(Char::isDigit) },
                                    label = { Text("周期（秒）") },
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(10.dp))
                        FolioSegmentedControl(
                            items = listOf(
                                "SHA1" to "SHA1",
                                "SHA256" to "SHA256",
                                "SHA512" to "SHA512",
                            ),
                            selectedValue = algorithm.uppercase(),
                            onSelect = { algorithm = it },
                        )
                    }
                }
            }

            if (!errorMsg.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = errorMsg.orEmpty(),
                    color = fk.danger,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Spacer(modifier = Modifier.height(18.dp))

            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !isBusy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("取消")
                }
                Button(
                    onClick = {
                        if (issuer.isBlank() && name.isBlank()) {
                            errorMsg = "请至少填写发行商或账号名"
                            return@Button
                        }
                        val pendingGroup = newGroupInput.trim().trim('/')
                        val finalGroups = buildList {
                            addAll(selectedGroups)
                            if (pendingGroup.isNotEmpty() && pendingGroup !in selectedGroups) {
                                add(pendingGroup)
                            }
                        }

                        if (isOtherTypeEditing) {
                            onSave(
                                editingEntry?.uuid,
                                FfiEntryInput(
                                    otpType = FfiOtpType.OTHER,
                                    name = name.trim(),
                                    issuer = issuer.trim(),
                                    secret = null,
                                    note = note.trim(),
                                    favorite = editingEntry?.favorite ?: false,
                                    groups = finalGroups,
                                    digits = null,
                                    period = null,
                                    counter = null,
                                    algorithm = null,
                                ),
                            )
                            return@Button
                        }

                        if (!isEditing && secret.isBlank()) {
                            errorMsg = "新增账号时密钥不能为空"
                            return@Button
                        }
                        if (!isEditing && otpType == FfiOtpType.OTHER) {
                            errorMsg = "新建账号不支持非标准 OTP 类型"
                            return@Button
                        }
                        val digits = digitsText.toUIntOrNull()?.takeIf { it in 4u..10u }
                        if (digits == null) {
                            errorMsg = "位数需在 4 到 10 之间"
                            return@Button
                        }
                        val period = if (otpType == FfiOtpType.HOTP) {
                            null
                        } else {
                            periodText.toUIntOrNull()?.takeIf { it > 0u } ?: run {
                                errorMsg = "周期必须大于 0 秒"
                                return@Button
                            }
                        }
                        val counter = if (otpType == FfiOtpType.HOTP) {
                            counterText.toULongOrNull() ?: run {
                                errorMsg = "计数器格式无效"
                                return@Button
                            }
                        } else {
                            null
                        }

                        onSave(
                            editingEntry?.uuid,
                            FfiEntryInput(
                                otpType = otpType,
                                name = name.trim(),
                                issuer = issuer.trim(),
                                secret = secret.trim().ifBlank { null },
                                note = note.trim(),
                                favorite = editingEntry?.favorite ?: sourceInput?.favorite ?: false,
                                groups = finalGroups,
                                digits = digits,
                                period = period,
                                counter = counter,
                                algorithm = algorithm,
                            ),
                        )
                    },
                    enabled = !isBusy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(if (isEditing) "保存修改" else "保存账号")
                }
            }
        }
    }
}
