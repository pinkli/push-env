//! 每个 target 的单调递增版本号，持久化在 `state.json`。

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub targets: BTreeMap<String, TargetState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetState {
    #[serde(default)]
    pub rev: u64,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub updated_by: String,
}

impl State {
    pub fn load(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join("state.json");
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    /// 原子替换（临时文件 + rename），失败不会留下半写的 JSON。
    pub fn save(&self, data_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let body = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let tmp = data_dir.join(format!(".state.json.tmp.{}.{}", std::process::id(), nanos));

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(&body)?;
            file.sync_all()?;
        }

        fs::rename(&tmp, data_dir.join("state.json"))?;
        Ok(())
    }

    pub fn rev(&self, target: &str) -> u64 {
        self.targets.get(target).map_or(0, |state| state.rev)
    }

    pub fn commit(&mut self, target: &str, rev: u64, actor: &str, now: i64) {
        let entry = self.targets.entry(target.to_string()).or_default();
        entry.rev = rev;
        entry.updated_at = now;
        entry.updated_by = actor.to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_state_starts_at_zero() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::load(dir.path()).unwrap();
        assert_eq!(state.rev("app"), 0);
    }

    #[test]
    fn commit_persists_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::load(dir.path()).unwrap();
        state.commit("app", 7, "alice", 1_700_000_000);
        state.save(dir.path()).unwrap();

        let loaded = State::load(dir.path()).unwrap();
        assert_eq!(loaded.rev("app"), 7);
        let entry = &loaded.targets["app"];
        assert_eq!(entry.updated_by, "alice");
        assert_eq!(entry.updated_at, 1_700_000_000);
    }
}
