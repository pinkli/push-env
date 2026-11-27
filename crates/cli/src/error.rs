//! CLI 统一错误类型。退出码约定见 README。

use push_env_core::auth::AuthError;
use push_env_core::codec::CodecError;
use push_env_core::framing::FrameError;
use push_env_core::secret::SecretError;

use crate::config::ConfigError;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Secret(#[from] SecretError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("failed to encode json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("authentication failed")]
    Authentication,
    #[error("revision conflict: {0}")]
    Conflict(String),
    #[error("server error: {0}")]
    Server(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("unexpected response from server: {0}")]
    Unexpected(String),
}

impl CliError {
    /// 0 成功（由调用方处理）、1 用户/本地错误、2 认证失败、3 冲突、
    /// 4 服务端错误、5 传输错误。
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_)
            | Self::Io(_)
            | Self::Config(_)
            | Self::Auth(_)
            | Self::Codec(_)
            | Self::Secret(_)
            | Self::NotFound(_)
            | Self::Json(_) => 1,
            Self::Authentication => 2,
            Self::Conflict(_) => 3,
            Self::Server(_) | Self::Unexpected(_) => 4,
            Self::Frame(_) | Self::Transport(_) => 5,
        }
    }
}
