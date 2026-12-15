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
    VaultNotInitialized,
    VaultAlreadyExists,
    VaultLocked,
    InvalidInput(String),
    Shortcut(String),
    StatePoisoned,
    Serialization(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => write!(f, "{err}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Dpapi(msg) => write!(f, "DPAPI error: {msg}"),
            Self::Clipboard(msg) => write!(f, "Clipboard error: {msg}"),
            Self::VaultNotInitialized => write!(f, "保险库尚未初始化"),
            Self::VaultAlreadyExists => write!(f, "保险库已存在"),
            Self::VaultLocked => write!(f, "保险库已锁定，请先解锁"),
            Self::InvalidInput(msg) => write!(f, "{msg}"),
            Self::Shortcut(msg) => write!(f, "快捷键错误: {msg}"),
            Self::StatePoisoned => write!(f, "内部会话状态异常，请重启应用"),
            Self::Serialization(msg) => write!(f, "序列化错误: {msg}"),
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
        Self::Io(err.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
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
