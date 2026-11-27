//! CLI 侧配置：profile / group / 仓库级指针。
//!
//! 这里**没有任何秘密**：只有 ssh 主机别名、key 名、target 名。
//! 口令每条命令从 `/dev/tty` 读取，不落盘。

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const PROJECT_FILE: &str = ".push-env.toml";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CliConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    /// 直接复用 `~/.ssh/config` 里的 Host 别名。
    pub ssh_host: String,
    /// 服务端 `[[keys]]` 的 id。
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target: Option<String>,
    /// 可选：覆盖远端命令（默认依赖 authorized_keys 的 forced command）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_command: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Group {
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectFile {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

/// 已解析的连接上下文。
pub struct Context {
    pub profile_name: String,
    pub profile: Profile,
    pub config: CliConfig,
    project: ProjectFile,
}

/// `--group` 扇出时的单个成员。
#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub profile: Profile,
    pub target: String,
}

impl Context {
    pub fn load(profile_flag: Option<&str>) -> Result<Self, ConfigError> {
        let config = CliConfig::load(&config_path())?;
        let project = load_project(Path::new("."))?;
        let env_profile = env::var("PUSH_ENV_PROFILE")
            .ok()
            .filter(|value| !value.is_empty());

        Self::resolve(profile_flag, env_profile.as_deref(), &config, &project)
    }

    /// 优先级：`--profile` > `PUSH_ENV_PROFILE` > 仓库 `.push-env.toml` > `default_profile`。
    pub fn resolve(
        profile_flag: Option<&str>,
        env_profile: Option<&str>,
        config: &CliConfig,
        project: &ProjectFile,
    ) -> Result<Self, ConfigError> {
        let profile_name = profile_flag
            .or(env_profile)
            .map(str::to_string)
            .or_else(|| project.profile.clone())
            .or_else(|| config.default_profile.clone())
            .ok_or_else(|| {
                ConfigError::Message(
                    "no profile selected; create one with `push-env profile add`".to_string(),
                )
            })?;

        let profile = config.profiles.get(&profile_name).cloned().ok_or_else(|| {
            let available: Vec<&str> = config.profiles.keys().map(String::as_str).collect();
            ConfigError::Message(format!(
                "unknown profile {profile_name:?}; available: [{}]",
                available.join(", ")
            ))
        })?;

        Ok(Self {
            profile_name,
            profile,
            config: config.clone(),
            project: project.clone(),
        })
    }

    /// 解析分组：每个成员用各自 profile 的 `default_target`，`--target` 可统一覆盖。
    pub fn group(
        &self,
        name: &str,
        target_override: Option<&str>,
    ) -> Result<Vec<Member>, ConfigError> {
        let group = self.config.groups.get(name).ok_or_else(|| {
            let available: Vec<&str> = self.config.groups.keys().map(String::as_str).collect();
            ConfigError::Message(format!(
                "unknown group {name:?}; available: [{}]",
                available.join(", ")
            ))
        })?;

        if group.members.is_empty() {
            return Err(ConfigError::Message(format!(
                "group {name:?} has no members"
            )));
        }

        let mut members = Vec::with_capacity(group.members.len());
        for member_name in &group.members {
            let profile = self.config.profiles.get(member_name).ok_or_else(|| {
                ConfigError::Message(format!(
                    "group {name:?} references unknown profile {member_name:?}"
                ))
            })?;
            let target = target_override
                .map(str::to_string)
                .or_else(|| profile.default_target.clone())
                .ok_or_else(|| {
                    ConfigError::Message(format!(
                        "profile {member_name:?} has no default_target; pass --target"
                    ))
                })?;
            members.push(Member {
                name: member_name.clone(),
                profile: profile.clone(),
                target,
            });
        }
        Ok(members)
    }

    /// 优先级：`--target` > 仓库 `.push-env.toml` > `profile.default_target`。
    pub fn target(&self, flag: Option<&str>) -> Result<String, ConfigError> {
        flag.map(str::to_string)
            .or_else(|| self.project.target.clone())
            .or_else(|| self.profile.default_target.clone())
            .ok_or_else(|| {
                ConfigError::Message(
                    "no target selected; pass --target <id> or set default_target in the profile"
                        .to_string(),
                )
            })
    }
}

impl CliConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
                path: path.to_path_buf(),
                source,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let body = toml::to_string_pretty(self)?;
        atomic_write(path, &body)
    }
}

pub fn config_path() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return path.join("push-env").join("config.toml");
        }
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("push-env").join("config.toml")
}

pub fn load_project(dir: &Path) -> Result<ProjectFile, ConfigError> {
    let path = dir.join(PROJECT_FILE);
    match fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse { path, source }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ProjectFile::default()),
        Err(source) => Err(ConfigError::Read { path, source }),
    }
}

pub fn add_profile(
    path: &Path,
    name: &str,
    profile: Profile,
    force: bool,
) -> Result<(), ConfigError> {
    let mut config = CliConfig::load(path)?;
    if config.profiles.contains_key(name) && !force {
        return Err(ConfigError::Message(format!(
            "profile {name:?} already exists; use --force to overwrite"
        )));
    }
    config.profiles.insert(name.to_string(), profile);
    if config.default_profile.is_none() {
        config.default_profile = Some(name.to_string());
    }
    config.save(path)
}

pub fn set_default_profile(path: &Path, name: &str) -> Result<(), ConfigError> {
    let mut config = CliConfig::load(path)?;
    if !config.profiles.contains_key(name) {
        return Err(ConfigError::Message(format!("unknown profile {name:?}")));
    }
    config.default_profile = Some(name.to_string());
    config.save(path)
}

pub fn remove_profile(path: &Path, name: &str) -> Result<(), ConfigError> {
    let mut config = CliConfig::load(path)?;
    if config.profiles.remove(name).is_none() {
        return Err(ConfigError::Message(format!("unknown profile {name:?}")));
    }
    if config.default_profile.as_deref() == Some(name) {
        config.default_profile = None;
    }
    config.save(path)
}

fn atomic_write(path: &Path, body: &str) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("toml.tmp.{}.{}", std::process::id(), nanos));

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|source| ConfigError::Write {
                path: tmp.clone(),
                source,
            })?;
        file.write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|source| ConfigError::Write {
                path: tmp.clone(),
                source,
            })?;
    }

    fs::rename(&tmp, path).map_err(|source| ConfigError::Write {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(host: &str, target: Option<&str>) -> Profile {
        Profile {
            ssh_host: host.to_string(),
            key: "alice".to_string(),
            default_target: target.map(str::to_string),
            ssh_command: None,
        }
    }

    fn config_with(names: &[&str], default: Option<&str>) -> CliConfig {
        let mut config = CliConfig::default();
        for name in names {
            config
                .profiles
                .insert((*name).to_string(), profile(name, Some("app-staging")));
        }
        config.default_profile = default.map(str::to_string);
        config
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("push-env/config.toml");

        let mut config = config_with(&["work"], Some("work"));
        config.groups.insert(
            "staging".to_string(),
            Group {
                members: vec!["work".to_string()],
            },
        );
        config.save(&path).unwrap();

        let loaded = CliConfig::load(&path).unwrap();
        assert_eq!(loaded.default_profile.as_deref(), Some("work"));
        assert_eq!(loaded.profiles["work"].ssh_host, "work");
        assert_eq!(loaded.groups["staging"].members, vec!["work"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn missing_config_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let config = CliConfig::load(&dir.path().join("nope.toml")).unwrap();
        assert!(config.profiles.is_empty());
    }

    #[test]
    fn profile_precedence() {
        let config = config_with(&["a", "b", "c"], Some("a"));
        let project = ProjectFile {
            profile: Some("b".to_string()),
            target: Some("project-target".to_string()),
        };

        let explicit = Context::resolve(Some("c"), None, &config, &project).unwrap();
        assert_eq!(explicit.profile_name, "c");

        let from_env = Context::resolve(None, Some("c"), &config, &project).unwrap();
        assert_eq!(from_env.profile_name, "c");

        let from_project = Context::resolve(None, None, &config, &project).unwrap();
        assert_eq!(from_project.profile_name, "b");

        let fallback = Context::resolve(
            None,
            None,
            &config,
            &ProjectFile {
                profile: None,
                target: None,
            },
        )
        .unwrap();
        assert_eq!(fallback.profile_name, "a");
    }

    #[test]
    fn target_precedence() {
        let config = config_with(&["work"], Some("work"));
        let project = ProjectFile {
            profile: None,
            target: Some("project-target".to_string()),
        };
        let ctx = Context::resolve(None, None, &config, &project).unwrap();

        assert_eq!(ctx.target(Some("explicit")).unwrap(), "explicit");
        assert_eq!(ctx.target(None).unwrap(), "project-target");
    }

    #[test]
    fn unknown_profile_lists_available() {
        let config = config_with(&["a", "b"], Some("a"));
        let error = Context::resolve(Some("zzz"), None, &config, &ProjectFile::default())
            .err()
            .unwrap();
        let message = error.to_string();
        assert!(message.contains("zzz"));
        assert!(message.contains("a"));
        assert!(message.contains("b"));
    }

    #[test]
    fn missing_target_is_explained() {
        let mut config = CliConfig::default();
        config.profiles.insert("work".into(), profile("work", None));
        let ctx = Context::resolve(Some("work"), None, &config, &ProjectFile::default()).unwrap();
        assert!(ctx
            .target(None)
            .unwrap_err()
            .to_string()
            .contains("--target"));
    }

    #[test]
    fn add_profile_sets_first_default_and_requires_force_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        add_profile(&path, "work", profile("web1", Some("app")), false).unwrap();
        let config = CliConfig::load(&path).unwrap();
        assert_eq!(config.default_profile.as_deref(), Some("work"));

        assert!(add_profile(&path, "work", profile("web2", None), false).is_err());
        add_profile(&path, "work", profile("web2", None), true).unwrap();
        assert_eq!(
            CliConfig::load(&path).unwrap().profiles["work"].ssh_host,
            "web2"
        );
    }

    #[test]
    fn group_resolution_uses_member_targets_and_allows_override() {
        let mut config = config_with(&["web1", "web2"], Some("web1"));
        config.groups.insert(
            "staging".to_string(),
            Group {
                members: vec!["web1".to_string(), "web2".to_string()],
            },
        );
        let ctx = Context::resolve(Some("web1"), None, &config, &ProjectFile::default()).unwrap();

        let members = ctx.group("staging", None).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].name, "web1");
        assert_eq!(members[0].target, "app-staging");
        assert_eq!(members[1].profile.ssh_host, "web2");

        let overridden = ctx.group("staging", Some("other-target")).unwrap();
        assert_eq!(overridden[1].target, "other-target");
    }

    #[test]
    fn group_errors_are_explicit() {
        let mut config = config_with(&["web1"], Some("web1"));
        config.groups.insert(
            "broken".to_string(),
            Group {
                members: vec!["ghost".to_string()],
            },
        );
        let ctx = Context::resolve(Some("web1"), None, &config, &ProjectFile::default()).unwrap();

        assert!(ctx
            .group("nope", None)
            .unwrap_err()
            .to_string()
            .contains("unknown group"));
        assert!(ctx
            .group("broken", None)
            .unwrap_err()
            .to_string()
            .contains("ghost"));
    }

    #[test]
    fn remove_profile_clears_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        add_profile(&path, "work", profile("web1", None), false).unwrap();

        remove_profile(&path, "work").unwrap();
        let config = CliConfig::load(&path).unwrap();
        assert!(config.profiles.is_empty());
        assert!(config.default_profile.is_none());
    }
}
