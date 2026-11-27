//! 服务端配置模型（`server.toml`）。
//!
//! 这里只描述**公开信息**：target 白名单、写入策略、以及每个 key 的
//! `salt + Argon2 参数 + Ed25519 公钥`。文件中不存在任何口令或可冒充的凭据。
//!
//! CLI 的 `push-env key new` 也复用 [`KeyEntry`] 生成可公开分享的配置块。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::auth::{self, KdfParams, KeyRegistration, VerifyingKey};
use crate::codec::{b64_decode, b64_encode};
use crate::envfile::Format;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error(transparent)]
    Auth(#[from] auth::AuthError),
    #[error(transparent)]
    Codec(#[from] crate::codec::CodecError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    #[serde(default)]
    pub keys: Vec<KeyEntry>,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub id: String,
    /// base64 编码的 16 字节 salt。
    pub salt: String,
    /// Argon2 内存开销，单位字节。
    #[serde(default = "default_mem_bytes")]
    pub m: u64,
    #[serde(default = "default_time")]
    pub t: u32,
    #[serde(default = "default_parallelism")]
    pub p: u32,
    /// `ed25519:<base64>`，也接受不带前缀的 base64。
    pub pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetConfig {
    pub id: String,
    /// 必须是绝对路径；CLI 永远不传路径，只能引用 id。
    pub path: PathBuf,
    #[serde(default)]
    pub format: Format,
    /// 八进制字符串，如 `"0640"`。
    #[serde(default = "default_mode")]
    pub mode: String,
    /// `"*"` 表示允许所有 key。
    #[serde(default = "default_allowed_keys")]
    pub allowed_keys: Vec<String>,
    #[serde(default)]
    pub allow_read: bool,
    #[serde(default = "default_keep_versions")]
    pub keep_versions: usize,
}

fn default_mem_bytes() -> u64 {
    KdfParams::DEFAULT.mem_bytes()
}

fn default_time() -> u32 {
    KdfParams::DEFAULT.time
}

fn default_parallelism() -> u32 {
    KdfParams::DEFAULT.parallelism
}

fn default_mode() -> String {
    "0640".to_string()
}

fn default_allowed_keys() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_keep_versions() -> usize {
    20
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.data_dir.is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "data_dir must be absolute: {}",
                self.data_dir.display()
            )));
        }

        let mut seen_keys = std::collections::HashSet::new();
        for key in &self.keys {
            if key.id.trim().is_empty() {
                return Err(ConfigError::Invalid("key id must not be empty".into()));
            }
            if !seen_keys.insert(key.id.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "duplicate key id: {}",
                    key.id
                )));
            }
            key.kdf_params()?;
            key.salt_bytes()?;
            key.verifying_key()?;
        }

        if self.targets.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one target must be configured".into(),
            ));
        }

        let mut seen_targets = std::collections::HashSet::new();
        for target in &self.targets {
            if target.id.trim().is_empty() {
                return Err(ConfigError::Invalid("target id must not be empty".into()));
            }
            if !seen_targets.insert(target.id.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "duplicate target id: {}",
                    target.id
                )));
            }
            if !target.path.is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "target {} path must be absolute: {}",
                    target.id,
                    target.path.display()
                )));
            }
            target.mode_bits()?;
            if target.keep_versions == 0 {
                return Err(ConfigError::Invalid(format!(
                    "target {} keep_versions must be >= 1",
                    target.id
                )));
            }
        }

        Ok(())
    }

    pub fn key(&self, id: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|key| key.id == id)
    }

    pub fn target(&self, id: &str) -> Option<&TargetConfig> {
        self.targets.iter().find(|target| target.id == id)
    }
}

impl KeyEntry {
    /// 由一次 `register_key` 的结果生成配置条目（只含公开信息）。
    pub fn from_registration(id: impl Into<String>, registration: &KeyRegistration) -> Self {
        Self {
            id: id.into(),
            salt: b64_encode(&registration.salt),
            m: registration.params.mem_bytes(),
            t: registration.params.time,
            p: registration.params.parallelism,
            pubkey: format!(
                "ed25519:{}",
                b64_encode(&registration.verifying_key.to_bytes())
            ),
        }
    }

    pub fn kdf_params(&self) -> Result<KdfParams, ConfigError> {
        KdfParams::from_wire(self.m, self.t, self.p).map_err(ConfigError::Auth)
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        let salt = b64_decode(&self.salt)?;
        if salt.len() != auth::SALT_LEN {
            return Err(ConfigError::Invalid(format!(
                "key {} salt must be {} bytes, got {}",
                self.id,
                auth::SALT_LEN,
                salt.len()
            )));
        }
        Ok(salt)
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, ConfigError> {
        let raw = self.pubkey.strip_prefix("ed25519:").unwrap_or(&self.pubkey);
        let bytes = b64_decode(raw)?;
        auth::verifying_key_from_bytes(&bytes)
            .map_err(|_| ConfigError::Invalid(format!("key {} has an invalid public key", self.id)))
    }
}

impl TargetConfig {
    pub fn mode_bits(&self) -> Result<u32, ConfigError> {
        let raw = self.mode.trim_start_matches("0o");
        let mode = u32::from_str_radix(raw, 8).map_err(|_| {
            ConfigError::Invalid(format!(
                "target {} has invalid mode: {:?}",
                self.id, self.mode
            ))
        })?;
        if mode > 0o777 {
            return Err(ConfigError::Invalid(format!(
                "target {} mode must be within 0777: {:?}",
                self.id, self.mode
            )));
        }
        Ok(mode)
    }

    pub fn env_format(&self) -> Format {
        self.format
    }

    pub fn allows_key(&self, key: &str) -> bool {
        self.allowed_keys
            .iter()
            .any(|allowed| allowed == "*" || allowed == key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_registration() -> KeyRegistration {
        auth::register_key(
            "passphrase",
            KdfParams {
                mem_kib: 8,
                time: 1,
                parallelism: 1,
            },
        )
        .unwrap()
    }

    fn base_config() -> String {
        r#"
data_dir = "/var/lib/push-env"

[[targets]]
id = "app-staging"
path = "/srv/app-staging/.env"
format = "dotenv"
mode = "0640"
"#
        .to_string()
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let config = ServerConfig::from_toml(&base_config()).unwrap();
        let target = &config.targets[0];
        assert_eq!(target.id, "app-staging");
        assert_eq!(target.env_format(), Format::Dotenv);
        assert_eq!(target.mode_bits().unwrap(), 0o640);
        assert_eq!(target.keep_versions, 20);
        assert!(target.allows_key("ANYTHING"));
        assert!(!target.allow_read);
    }

    #[test]
    fn key_entry_roundtrips_through_toml() {
        let registration = fast_registration();
        let entry = KeyEntry::from_registration("alice", &registration);

        let text = toml::to_string(&entry).unwrap();
        let parsed: KeyEntry = toml::from_str(&text).unwrap();

        assert_eq!(parsed.verifying_key().unwrap(), registration.verifying_key);
        assert_eq!(parsed.salt_bytes().unwrap(), registration.salt);
        assert_eq!(parsed.kdf_params().unwrap(), registration.params);
    }

    #[test]
    fn rejects_duplicate_targets() {
        let mut text = base_config();
        text.push_str(
            r#"
[[targets]]
id = "app-staging"
path = "/srv/other/.env"
"#,
        );
        assert!(matches!(
            ServerConfig::from_toml(&text),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_relative_target_paths() {
        let text = base_config().replace("/srv/app-staging/.env", "app.env");
        assert!(matches!(
            ServerConfig::from_toml(&text),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_bad_mode() {
        let text = base_config().replace("\"0640\"", "\"999\"");
        assert!(matches!(
            ServerConfig::from_toml(&text),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_unknown_format() {
        let text = base_config().replace("\"dotenv\"", "\"ini\"");
        assert!(matches!(
            ServerConfig::from_toml(&text),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let registration = fast_registration();
        let entry = KeyEntry::from_registration("alice", &registration);
        let config = ServerConfig {
            data_dir: PathBuf::from("/var/lib/push-env"),
            keys: vec![entry.clone(), entry],
            targets: Vec::new(),
        };
        assert!(matches!(config.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_invalid_key_material() {
        let config = ServerConfig {
            data_dir: PathBuf::from("/var/lib/push-env"),
            keys: vec![KeyEntry {
                id: "alice".into(),
                salt: "AAAA".into(),
                m: 8192,
                t: 1,
                p: 1,
                pubkey: "ed25519:AAAA".into(),
            }],
            targets: Vec::new(),
        };
        assert!(config.validate().is_err());
    }
}
