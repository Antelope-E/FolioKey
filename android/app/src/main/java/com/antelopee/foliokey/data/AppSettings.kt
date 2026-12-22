package com.antelopee.foliokey.data

enum class ThemeMode(val key: String, val label: String) {
    SYSTEM("system", "跟随系统"),
    DARK("dark", "深色"),
    LIGHT("light", "浅色");

    companion object {
        fun fromKey(key: String?): ThemeMode =
            entries.firstOrNull { it.key == key } ?: SYSTEM
    }
}

enum class NextOtpMode(val key: String, val label: String) {
    OFF("off", "关闭"),
    THRESHOLD("threshold", "临近切换时显示 (≤10秒)"),
    ALWAYS("always", "始终显示");

    companion object {
        fun fromKey(key: String?): NextOtpMode =
            entries.firstOrNull { it.key == key } ?: THRESHOLD
    }
}

enum class CardDensity(val key: String, val label: String) {
    STANDARD("standard", "标准"),
    COMPACT("compact", "紧凑"),
    MINIMAL("minimal", "极简");

    companion object {
        fun fromKey(key: String?): CardDensity =
            entries.firstOrNull { it.key == key } ?: STANDARD
    }
}

enum class TapBehavior(val key: String, val label: String) {
    FOCUS_AND_COPY("focus_and_copy", "直点复制"),
    FOCUS_ONLY_THEN_COPY("focus_only_then_copy", "先聚焦再复制");

    companion object {
        fun fromKey(key: String?): TapBehavior =
            entries.firstOrNull { it.key == key } ?: FOCUS_AND_COPY
    }
}

data class AppSettings(
    val deviceId: String = "",
    val localDeviceName: String = "",
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val hideCodesByDefault: Boolean = true,
    val nextOtpMode: NextOtpMode = NextOtpMode.THRESHOLD,
    val nextOtpThresholdSecs: Int = 10,
    val clipboardClearSecs: Int = 15,
    val autoLockMinutes: Int = 5,
    val flagSecureEnabled: Boolean = true,
    val biometricUnlockEnabled: Boolean = false,
    val gridColumns: Int = 1,
    val cardDensity: CardDensity = CardDensity.STANDARD,
    val tapBehavior: TapBehavior = TapBehavior.FOCUS_AND_COPY,
    val entryOrder: List<String> = emptyList(),
    val folderOrder: Map<String, List<String>> = emptyMap(),
    val autoCheckUpdates: Boolean = false,
    val lastUpdateCheckEpochMs: Long = 0L,
) {
    val localDeviceId: String
        get() = deviceId
}
