use std::fmt;

use foliokey_core::CoreError;
use serde::Serialize;

/// Unified error type returned by all FolioKey desktop IPC commands.
#[derive(Debug)]
pub enum AppError {
    Core(CoreError),
    Io(String),
    Dpapi(String),
    Clipboard(String),
    SyncMetaCorrupted(String),
    VaultNotInitialized,
    VaultAlreadyExists,
    VaultLocked,
    InvalidInput(String),
    Shortcut(String),
    StatePoisoned,
    Serialization,
}

fn format_core_error(err: &CoreError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match err {
        CoreError::InvalidPassword => write!(f, "主密码不正确"),
        CoreError::NoPasswordSlot => write!(f, "该备份文件缺少密码槽，无法通过密码解密"),
        CoreError::UnsupportedVaultVersion(v) => write!(f, "不支持的保险库格式版本 ({v})"),
        CoreError::UnsupportedDbVersion(v) => write!(f, "不支持的数据库版本 ({v})"),
        CoreError::CorruptedCiphertext(_) => write!(f, "密文数据已损坏或密码不匹配"),
        CoreError::InvalidScryptParams(_) => write!(f, "密钥派生参数无效或超出安全限制"),
        CoreError::InvalidJson(_) => write!(f, "文件内容不是有效的 JSON 格式"),
        CoreError::InvalidUtf8(_) => write!(f, "文件内容编码无效"),
        CoreError::InvalidBase32Secret(_) => {
            write!(f, "密钥格式无效（需为有效的 Base32 编码）")
        }
        CoreError::UnsupportedOtpType(t) => write!(f, "暂不支持该验证码类型：{t}"),
        CoreError::UnsupportedAlgorithm(a) => write!(f, "暂不支持该哈希算法：{a}"),
        CoreError::InvalidOtpParameters(_) => write!(f, "验证码参数无效"),
        CoreError::EncryptionFailed(_) => write!(f, "本地加密操作失败"),
        CoreError::InvalidOtpAuthUri(_) => write!(f, "无效的 otpauth:// 链接格式"),
        CoreError::EntryNotFound(_) => write!(f, "未找到指定账号条目"),
        CoreError::GroupNotFound(_) => write!(f, "未找到指定分组"),
        CoreError::InvalidFolderPath(_) => write!(f, "目录路径格式无效"),
        CoreError::CounterOverflow(_) => write!(f, "HOTP 计数器已达上限"),
        CoreError::ClockSkewExceeded { .. } => {
            write!(f, "设备时间偏差过大，请校准系统时间后重试")
        }
        CoreError::PairingExpired => write!(f, "配对会话已过期，请重新生成"),
        CoreError::SyncAuthFailed(_) => write!(f, "同步身份验证失败"),
        CoreError::SyncFrameTooLarge { .. } => write!(f, "同步数据包体积超出安全限制"),
        CoreError::InvalidSyncProtocol(_) | CoreError::SyncSequenceMismatch { .. } => {
            write!(f, "同步协议校验失败")
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => format_core_error(err, f),
            Self::Io(msg) => write!(f, "{msg}"),
            Self::Dpapi(msg) => write!(f, "{msg}"),
            Self::Clipboard(msg) => write!(f, "{msg}"),
            Self::SyncMetaCorrupted(msg) => write!(f, "同步元数据已损坏：{msg}"),
            Self::VaultNotInitialized => write!(f, "保险库尚未初始化"),
            Self::VaultAlreadyExists => write!(f, "保险库已存在"),
            Self::VaultLocked => write!(f, "保险库已锁定，请先解锁"),
            Self::InvalidInput(msg) => write!(f, "{msg}"),
            Self::Shortcut(msg) => write!(f, "快捷键设置失败：{msg}"),
            Self::StatePoisoned => write!(f, "内部会话状态异常，请重启应用"),
            Self::Serialization => write!(f, "数据格式解析失败"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<CoreError> for AppError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        eprintln!(
            "FolioKey I/O error: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
        let msg = match err.kind() {
            std::io::ErrorKind::NotFound => "目标文件或目录不存在",
            std::io::ErrorKind::PermissionDenied => "没有访问目标文件或目录的权限",
            std::io::ErrorKind::AlreadyExists => "目标文件已存在",
            _ => "文件读写失败，请检查磁盘状态或稍后重试",
        };
        Self::Io(msg.to_owned())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        eprintln!(
            "FolioKey JSON error: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
        Self::Serialization
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type AppResult<T> = std::result::Result<T, AppError>;
