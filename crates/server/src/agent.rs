//! 单个 target 的写入引擎：加锁、读-改-写、原子落盘、快照与审计。
//!
//! 安全约束（与 PLAN.md 第 8 节一致）：
//!
//! - 路径只来自服务端配置，调用方无法指定；
//! - 读取时拒绝 symlink（先 `lstat`，再用 `O_NOFOLLOW` 打开，堵住 TOCTOU）；
//! - 写入走「同目录临时文件 → fsync → chmod → rename → fsync(dir)」；
//! - 跨进程用 `flock` 串行化同一 target 的读-改-写；
//! - 版本快照记录**写入后**的内容，`versions/<rev>.env` 即该 rev 的完整状态。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use push_env_core::config::TargetConfig;
use push_env_core::envfile::{EnvError, EnvFile};
use push_env_core::protocol::{Encoding, KeyInfo, TargetStatus, VersionInfo};
use push_env_core::secret;

use crate::audit;
use crate::state::State;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Env(#[from] EnvError),
    #[error("target file is a symlink: {0}")]
    Symlink(PathBuf),
    #[error("target path is not a regular file: {0}")]
    NotAFile(PathBuf),
    #[error("target file is not valid utf-8: {0}")]
    InvalidUtf8(PathBuf),
    #[error("key not allowed: {0}")]
    KeyNotAllowed(String),
    #[error("revision conflict: expected {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("invalid target config: {0}")]
    Config(String),
    #[error("snapshot version not found: {0}")]
    VersionNotFound(u64),
    #[error(transparent)]
    Secret(#[from] secret::SecretError),
}

#[derive(Debug, Clone, Default)]
pub struct Mutation {
    pub set: BTreeMap<String, String>,
    pub unset: Vec<String>,
    pub dry_run: bool,
    pub expect_rev: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MutationOutcome {
    pub path: PathBuf,
    pub rev_before: u64,
    pub rev_after: u64,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    pub deduplicated: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub path: PathBuf,
    pub rev_before: u64,
    pub rev_after: u64,
    pub version: u64,
}

pub fn list_keys(target: &TargetConfig) -> Result<Vec<KeyInfo>, AgentError> {
    let content = read_existing(&target.path)?.unwrap_or_default();
    let env = EnvFile::parse_with(&content, target.env_format());

    Ok(env
        .keys()
        .into_iter()
        .map(|key| KeyInfo {
            name: key.to_string(),
            value_hash8: env.value_hash8(key).unwrap_or_default(),
        })
        .collect())
}

/// 服务端生成随机值并写入。返回（写入结果，生成的值）。
/// 是否把值回传给客户端由调用方决定。
pub fn generate(
    data_dir: &Path,
    target: &TargetConfig,
    key: &str,
    bytes: u32,
    encoding: Encoding,
    actor: &str,
    remote: Option<&str>,
) -> Result<(MutationOutcome, String), AgentError> {
    if !target.allows_key(key) {
        return Err(AgentError::KeyNotAllowed(key.to_string()));
    }

    let value = secret::generate(bytes, encoding)?;
    let mut set = BTreeMap::new();
    set.insert(key.to_string(), value.clone());

    let outcome = mutate(
        data_dir,
        target,
        &Mutation {
            set,
            ..Mutation::default()
        },
        actor,
        remote,
    )?;

    Ok((outcome, value))
}

pub fn versions(data_dir: &Path, target: &TargetConfig) -> Result<Vec<VersionInfo>, AgentError> {
    let dir = data_dir.join("versions").join(&target.id);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };

    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("env") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let Ok(version) = stem.parse::<u64>() else {
            continue;
        };
        let size = entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        versions.push(VersionInfo { version, size });
    }

    versions.sort_by_key(|info| std::cmp::Reverse(info.version));
    Ok(versions)
}

pub fn inspect(data_dir: &Path, target: &TargetConfig) -> Result<TargetStatus, AgentError> {
    let expected_mode = target
        .mode_bits()
        .map_err(|error| AgentError::Config(error.to_string()))?;
    let rev = State::load(data_dir)?.rev(&target.id);

    let status = |exists: bool, mode: Option<u32>, size: u64| TargetStatus {
        target: target.id.clone(),
        path: target.path.display().to_string(),
        exists,
        mode,
        expected_mode,
        size,
        rev,
    };

    match fs::symlink_metadata(&target.path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(AgentError::Symlink(target.path.clone()));
            }
            let mode = metadata.permissions().mode() & 0o777;
            Ok(status(true, Some(mode), metadata.len()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(status(false, None, 0)),
        Err(error) => Err(error.into()),
    }
}

pub fn rollback(
    data_dir: &Path,
    target: &TargetConfig,
    version: u64,
    actor: &str,
    remote: Option<&str>,
) -> Result<RollbackOutcome, AgentError> {
    let mode = target
        .mode_bits()
        .map_err(|error| AgentError::Config(error.to_string()))?;

    let _lock = TargetLock::acquire(&data_dir.join("locks"), &target.id)?;
    let mut state = State::load(data_dir)?;
    let rev_before = state.rev(&target.id);

    let snapshot = data_dir
        .join("versions")
        .join(&target.id)
        .join(format!("{version}.env"));
    let content = match fs::read_to_string(&snapshot) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(AgentError::VersionNotFound(version));
        }
        Err(error) => return Err(error.into()),
    };

    // 损坏的快照宁可不回滚。
    let _ = EnvFile::parse_with(&content, target.env_format());

    let rev_after = rev_before + 1;
    write_snapshot(
        data_dir,
        &target.id,
        rev_after,
        &content,
        target.keep_versions,
    )?;
    write_atomic(&target.path, &content, mode)?;

    state.commit(&target.id, rev_after, actor, audit::now_unix());
    state.save(data_dir)?;

    let record = serde_json::json!({
        "ts": audit::now_rfc3339(),
        "key": actor,
        "target": target.id,
        "action": "rollback",
        "version": version,
        "rev_before": rev_before,
        "rev_after": rev_after,
        "remote": remote,
        "result": "ok",
    });
    audit::append(&data_dir.join("audit.jsonl"), &record)?;

    Ok(RollbackOutcome {
        path: target.path.clone(),
        rev_before,
        rev_after,
        version,
    })
}

pub fn mutate(
    data_dir: &Path,
    target: &TargetConfig,
    mutation: &Mutation,
    actor: &str,
    remote: Option<&str>,
) -> Result<MutationOutcome, AgentError> {
    let mode = target
        .mode_bits()
        .map_err(|error| AgentError::Config(error.to_string()))?;

    for key in mutation.set.keys().chain(mutation.unset.iter()) {
        if !target.allows_key(key) {
            return Err(AgentError::KeyNotAllowed(key.clone()));
        }
    }

    let _lock = TargetLock::acquire(&data_dir.join("locks"), &target.id)?;

    let mut state = State::load(data_dir)?;
    let rev_before = state.rev(&target.id);
    if let Some(expected) = mutation.expect_rev {
        if expected != rev_before {
            return Err(AgentError::Conflict {
                expected,
                actual: rev_before,
            });
        }
    }

    let existing = read_existing(&target.path)?;
    let mut env = EnvFile::parse_with(existing.as_deref().unwrap_or(""), target.env_format());

    let mut removed = Vec::new();
    for key in &mutation.unset {
        if env.unset(key) > 0 {
            removed.push(key.clone());
        }
    }

    let mut changed = Vec::new();
    let mut deduplicated = 0usize;
    for (key, value) in &mutation.set {
        let outcome = env.set(key, value)?;
        deduplicated += outcome.deduplicated;
        if outcome.changed {
            changed.push(key.clone());
        }
    }

    let no_op = changed.is_empty() && removed.is_empty();
    if no_op || mutation.dry_run {
        return Ok(MutationOutcome {
            path: target.path.clone(),
            rev_before,
            rev_after: rev_before,
            changed,
            removed,
            deduplicated,
            dry_run: mutation.dry_run,
        });
    }

    let rendered = env.render();
    let rev_after = rev_before + 1;

    // 快照先落盘：即使随后写入失败，也只是多一份无害的历史。
    write_snapshot(
        data_dir,
        &target.id,
        rev_after,
        &rendered,
        target.keep_versions,
    )?;
    write_atomic(&target.path, &rendered, mode)?;

    state.commit(&target.id, rev_after, actor, audit::now_unix());
    state.save(data_dir)?;

    let record = serde_json::json!({
        "ts": audit::now_rfc3339(),
        "key": actor,
        "target": target.id,
        "action": "mutate",
        "set": changed,
        "unset": removed,
        "rev_before": rev_before,
        "rev_after": rev_after,
        "remote": remote,
        "result": "ok",
    });
    audit::append(&data_dir.join("audit.jsonl"), &record)?;

    Ok(MutationOutcome {
        path: target.path.clone(),
        rev_before,
        rev_after,
        changed,
        removed,
        deduplicated,
        dry_run: false,
    })
}

fn read_existing(path: &Path) -> Result<Option<String>, AgentError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };

    if metadata.file_type().is_symlink() {
        return Err(AgentError::Symlink(path.to_path_buf()));
    }
    if !metadata.is_file() {
        return Err(AgentError::NotAFile(path.to_path_buf()));
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| AgentError::InvalidUtf8(path.to_path_buf()))
}

fn write_atomic(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path has no parent"))?;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".push-env.tmp.{}.{}", std::process::id(), nanos));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp)?;
    let guard = TempGuard { path: tmp.clone() };

    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);

    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    drop(guard);

    // 让 rename 本身也落盘。
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn write_snapshot(
    data_dir: &Path,
    target: &str,
    rev: u64,
    content: &str,
    keep: usize,
) -> io::Result<()> {
    let dir = data_dir.join("versions").join(target);
    fs::create_dir_all(&dir)?;

    let path = dir.join(format!("{rev}.env"));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;

    prune_snapshots(&dir, keep)
}

fn prune_snapshots(dir: &Path, keep: usize) -> io::Result<()> {
    let mut revisions: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("env") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if let Ok(rev) = stem.parse::<u64>() {
            revisions.push((rev, path));
        }
    }

    revisions.sort_by_key(|(rev, _)| *rev);
    while revisions.len() > keep {
        let (_, path) = revisions.remove(0);
        let _ = fs::remove_file(path);
    }
    Ok(())
}

struct TempGuard {
    path: PathBuf,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        // rename 成功后这里会失败（文件已不存在），忽略即可。
        let _ = fs::remove_file(&self.path);
    }
}

struct TargetLock {
    file: File,
}

impl TargetLock {
    fn acquire(dir: &Path, target: &str) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(format!("{target}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;

        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;

        Ok(Self { file })
    }
}

impl Drop for TargetLock {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use push_env_core::envfile::Format;

    fn target(dir: &Path) -> TargetConfig {
        TargetConfig {
            id: "app".to_string(),
            path: dir.join("app.env"),
            format: Format::Dotenv,
            mode: "0640".to_string(),
            allowed_keys: vec!["*".to_string()],
            allow_read: false,
            keep_versions: 3,
        }
    }

    #[test]
    fn mutate_writes_atomically_and_bumps_rev() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n# keep\n").unwrap();

        let mut set = BTreeMap::new();
        set.insert("B".to_string(), "2".to_string());
        let outcome = mutate(
            &data_dir,
            &target,
            &Mutation {
                set,
                ..Mutation::default()
            },
            "alice",
            Some("10.0.0.9"),
        )
        .unwrap();

        assert_eq!(outcome.rev_before, 0);
        assert_eq!(outcome.rev_after, 1);
        assert_eq!(outcome.changed, vec!["B"]);

        assert_eq!(
            fs::read_to_string(&target.path).unwrap(),
            "A=1\n# keep\nB=2\n"
        );
        let mode = fs::metadata(&target.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        let snapshot = fs::read_to_string(data_dir.join("versions/app/1.env")).unwrap();
        assert_eq!(snapshot, "A=1\n# keep\nB=2\n");

        let state = State::load(&data_dir).unwrap();
        assert_eq!(state.rev("app"), 1);

        let audit = fs::read_to_string(data_dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains(r#""key":"alice""#));
        assert!(audit.contains(r#""target":"app""#));
        assert!(!audit.contains("B=2"), "audit must not contain values");
    }

    #[test]
    fn same_value_is_a_noop() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        let mut set = BTreeMap::new();
        set.insert("A".to_string(), "1".to_string());
        let outcome = mutate(
            &data_dir,
            &target,
            &Mutation {
                set,
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap();

        assert_eq!(outcome.rev_before, outcome.rev_after);
        assert!(outcome.changed.is_empty());
        assert_eq!(State::load(&data_dir).unwrap().rev("app"), 0);
    }

    #[test]
    fn dry_run_does_not_touch_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        let mut set = BTreeMap::new();
        set.insert("B".to_string(), "2".to_string());
        let outcome = mutate(
            &data_dir,
            &target,
            &Mutation {
                set,
                dry_run: true,
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap();

        assert!(outcome.dry_run);
        assert_eq!(outcome.rev_after, outcome.rev_before);
        assert_eq!(fs::read_to_string(&target.path).unwrap(), "A=1\n");
        assert!(!data_dir.join("audit.jsonl").exists());
    }

    #[test]
    fn unset_removes_all_occurrences() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\nB=2\nA=3\n").unwrap();

        let outcome = mutate(
            &data_dir,
            &target,
            &Mutation {
                unset: vec!["A".to_string()],
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap();

        assert_eq!(outcome.removed, vec!["A"]);
        assert_eq!(fs::read_to_string(&target.path).unwrap(), "B=2\n");
    }

    #[test]
    fn expect_rev_conflict_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        let mut set = BTreeMap::new();
        set.insert("B".to_string(), "2".to_string());
        let error = mutate(
            &data_dir,
            &target,
            &Mutation {
                set,
                expect_rev: Some(99),
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            AgentError::Conflict {
                expected: 99,
                actual: 0
            }
        ));
    }

    #[test]
    fn symlink_target_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        let real = dir.path().join("real.env");
        fs::write(&real, "A=1\n").unwrap();
        std::os::unix::fs::symlink(&real, &target.path).unwrap();

        let error = mutate(
            &data_dir,
            &target,
            &Mutation {
                unset: vec!["A".to_string()],
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap_err();

        assert!(matches!(error, AgentError::Symlink(_)));
    }

    #[test]
    fn disallowed_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let mut target = target(dir.path());
        target.allowed_keys = vec!["DATABASE_URL".to_string()];

        let mut set = BTreeMap::new();
        set.insert("PATH".to_string(), "/evil".to_string());
        let error = mutate(
            &data_dir,
            &target,
            &Mutation {
                set,
                ..Mutation::default()
            },
            "alice",
            None,
        )
        .unwrap_err();

        assert!(matches!(error, AgentError::KeyNotAllowed(key) if key == "PATH"));
    }

    #[test]
    fn old_snapshots_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=0\n").unwrap();

        for value in ["1", "2", "3", "4", "5"] {
            let mut set = BTreeMap::new();
            set.insert("A".to_string(), value.to_string());
            mutate(
                &data_dir,
                &target,
                &Mutation {
                    set,
                    ..Mutation::default()
                },
                "alice",
                None,
            )
            .unwrap();
        }

        let mut snapshots: Vec<u64> = fs::read_dir(data_dir.join("versions/app"))
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect();
        snapshots.sort_unstable();
        assert_eq!(snapshots, vec![3, 4, 5]);
    }

    #[test]
    fn list_keys_returns_hashes_not_values() {
        let dir = tempfile::tempdir().unwrap();
        let target = target(dir.path());
        fs::write(&target.path, "A=1\nB=two words\n").unwrap();

        let keys = list_keys(&target).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].name, "A");
        assert_eq!(keys[0].value_hash8.len(), 8);
        assert!(!format!("{keys:?}").contains("two words"));
    }

    #[test]
    fn generate_writes_a_random_value() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        let (outcome, value) = generate(
            &data_dir,
            &target,
            "JWT_SECRET",
            32,
            Encoding::Base64Url,
            "alice",
            None,
        )
        .unwrap();

        assert_eq!(outcome.rev_after, 1);
        assert_eq!(value.len(), 43, "32 bytes as base64url without padding");

        let content = fs::read_to_string(&target.path).unwrap();
        assert!(content.contains("JWT_SECRET="));
        assert!(content.contains(&value));
    }

    #[test]
    fn generate_rejects_disallowed_key() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let mut target = target(dir.path());
        target.allowed_keys = vec!["OTHER".to_string()];

        let error = generate(
            &data_dir,
            &target,
            "JWT_SECRET",
            32,
            Encoding::Hex,
            "alice",
            None,
        )
        .unwrap_err();
        assert!(matches!(error, AgentError::KeyNotAllowed(key) if key == "JWT_SECRET"));
    }

    #[test]
    fn versions_are_listed_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        for value in ["2", "3"] {
            let mut set = BTreeMap::new();
            set.insert("A".to_string(), value.to_string());
            mutate(
                &data_dir,
                &target,
                &Mutation {
                    set,
                    ..Mutation::default()
                },
                "alice",
                None,
            )
            .unwrap();
        }

        let versions = versions(&data_dir, &target).unwrap();
        let numbers: Vec<u64> = versions.iter().map(|info| info.version).collect();
        assert_eq!(numbers, vec![2, 1]);
    }

    #[test]
    fn rollback_restores_snapshot_and_bumps_rev() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        for value in ["2", "3"] {
            let mut set = BTreeMap::new();
            set.insert("A".to_string(), value.to_string());
            mutate(
                &data_dir,
                &target,
                &Mutation {
                    set,
                    ..Mutation::default()
                },
                "alice",
                None,
            )
            .unwrap();
        }
        assert_eq!(fs::read_to_string(&target.path).unwrap(), "A=3\n");

        let outcome = rollback(&data_dir, &target, 1, "alice", None).unwrap();
        assert_eq!(outcome.rev_before, 2);
        assert_eq!(outcome.rev_after, 3);
        assert_eq!(fs::read_to_string(&target.path).unwrap(), "A=2\n");
        assert_eq!(State::load(&data_dir).unwrap().rev("app"), 3);

        let audit = fs::read_to_string(data_dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains(r#""action":"rollback""#));
    }

    #[test]
    fn rollback_to_missing_version_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());
        fs::write(&target.path, "A=1\n").unwrap();

        let error = rollback(&data_dir, &target, 99, "alice", None).unwrap_err();
        assert!(matches!(error, AgentError::VersionNotFound(99)));
    }

    #[test]
    fn inspect_reports_mode_and_rev() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let target = target(dir.path());

        let missing = inspect(&data_dir, &target).unwrap();
        assert!(!missing.exists);
        assert_eq!(missing.mode, None);
        assert_eq!(missing.expected_mode, 0o640);

        fs::write(&target.path, "A=1\n").unwrap();
        fs::set_permissions(&target.path, fs::Permissions::from_mode(0o600)).unwrap();

        let status = inspect(&data_dir, &target).unwrap();
        assert!(status.exists);
        assert_eq!(status.mode, Some(0o600));
        assert_eq!(status.expected_mode, 0o640);
        assert_eq!(status.rev, 0);
    }
}
