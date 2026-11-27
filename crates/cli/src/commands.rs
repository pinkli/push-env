//! 各子命令的实现。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use push_env_core::auth::{self, KdfParams};
use push_env_core::config::KeyEntry;
use push_env_core::envfile::EnvFile;
use push_env_core::protocol::{Encoding, KeyInfo, Request, Response};
use push_env_core::secret;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{self, Context, Profile};
use crate::error::CliError;
use crate::transport;
use crate::tty;

/// 选择一个 target：单机（`--target`）或一组机器（`--group`）。
#[derive(Debug, Clone, Copy, Default)]
pub struct Select<'a> {
    pub target: Option<&'a str>,
    pub group: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
pub struct MutateOptions<'a> {
    pub select: Select<'a>,
    pub dry_run: bool,
    pub expect_rev: Option<u64>,
    pub json: bool,
}

pub fn key_new(id: &str) -> Result<(), CliError> {
    if id.trim().is_empty() {
        return Err(CliError::Usage("key id must not be empty".to_string()));
    }

    let passphrase = read_new_passphrase()?;
    if passphrase.chars().count() < 12 {
        eprintln!("warning: use a longer passphrase (>= 12 chars or a 4-word diceware phrase)");
    }

    let registration = auth::register_key(&passphrase, KdfParams::DEFAULT)?;
    let entry = KeyEntry::from_registration(id, &registration);
    let body = toml::to_string(&entry)
        .map_err(|error| CliError::Usage(format!("failed to serialize key entry: {error}")))?;

    println!("[[keys]]");
    print!("{body}");
    eprintln!("Add this block to server.toml. It contains no secrets and is safe to share.");
    Ok(())
}

pub fn profile_add(
    name: &str,
    ssh: String,
    key: String,
    target: Option<String>,
    ssh_command: Option<String>,
    force: bool,
) -> Result<(), CliError> {
    let profile = Profile {
        ssh_host: ssh,
        key,
        default_target: target,
        ssh_command,
    };
    let path = config::config_path();
    config::add_profile(&path, name, profile, force)?;

    println!("profile {name:?} saved to {}", path.display());
    println!("run `push-env use {name}` to make it the default");
    Ok(())
}

pub fn profile_list() -> Result<(), CliError> {
    let path = config::config_path();
    let config = config::CliConfig::load(&path)?;

    if config.profiles.is_empty() {
        println!("no profiles in {}", path.display());
        return Ok(());
    }

    let default = config.default_profile.clone().unwrap_or_default();
    for (name, profile) in &config.profiles {
        let marker = if *name == default { "*" } else { " " };
        println!(
            "{marker} {name}\t{}\tkey={}\ttarget={}",
            profile.ssh_host,
            profile.key,
            profile.default_target.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

pub fn profile_remove(name: &str) -> Result<(), CliError> {
    config::remove_profile(&config::config_path(), name)?;
    println!("profile {name:?} removed");
    Ok(())
}

pub fn use_profile(name: &str) -> Result<(), CliError> {
    config::set_default_profile(&config::config_path(), name)?;
    println!("default profile: {name}");
    Ok(())
}

pub fn targets(ctx: &Context, json: bool) -> Result<(), CliError> {
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, |session| {
        session.request(&Request::Targets)
    })?;

    let target_list = match response {
        Response::Targets { targets } => targets,
        other => return Err(unexpected(other)),
    };

    if json {
        return print_json(&serde_json::to_value(&target_list)?);
    }

    if target_list.is_empty() {
        println!("no targets configured on the server");
    }
    for target in target_list {
        println!("{}\t{}\t{}", target.id, target.path, target.format);
    }
    Ok(())
}

pub fn keys(ctx: &Context, select: Select<'_>, json: bool) -> Result<(), CliError> {
    if let Some(group) = select.group {
        return keys_group(ctx, group, select.target, json);
    }

    let target = ctx.target(select.target)?;
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Keys { target })
    })?;

    let keys = expect_keys(response)?;
    if json {
        return print_json(&serde_json::to_value(&keys)?);
    }
    print_keys(&keys);
    Ok(())
}

fn keys_group(
    ctx: &Context,
    group: &str,
    target_flag: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    let members = ctx.group(group, target_flag)?;
    let mut cache = PassphraseCache::default();
    let mut payload = Vec::new();

    for member in &members {
        let passphrase = cache.get(&member.name, &member.profile)?;
        let response = transport::with_session(&member.profile, passphrase, |session| {
            session.request(&Request::Keys {
                target: member.target.clone(),
            })
        })?;
        let keys = expect_keys(response)?;

        if json {
            payload.push(serde_json::json!({
                "member": member.name,
                "target": member.target,
                "keys": keys,
            }));
        } else {
            println!("[{}] {}", member.name, member.target);
            print_keys(&keys);
        }
    }

    if json {
        print_json(&serde_json::Value::Array(payload))?;
    }
    Ok(())
}

pub fn set(
    ctx: &Context,
    key: &str,
    from_stdin: bool,
    options: MutateOptions<'_>,
) -> Result<(), CliError> {
    let value = read_value(key, from_stdin)?;

    let mut set = BTreeMap::new();
    set.insert(key.to_string(), value.to_string());

    mutate(ctx, set, Vec::new(), options)
}

pub fn unset(ctx: &Context, key: &str, options: MutateOptions<'_>) -> Result<(), CliError> {
    mutate(ctx, BTreeMap::new(), vec![key.to_string()], options)
}

pub fn import(ctx: &Context, path: &Path, options: MutateOptions<'_>) -> Result<(), CliError> {
    let text = fs::read_to_string(path)?;
    warn_permissions(path);

    let env = EnvFile::parse(&text);
    let mut set = BTreeMap::new();
    for key in env.keys() {
        if let Some(value) = env.get(key) {
            set.insert(key.to_string(), value.to_string());
        }
    }

    if set.is_empty() {
        return Err(CliError::Usage(format!(
            "no KEY=VALUE entries found in {}",
            path.display()
        )));
    }

    mutate(ctx, set, Vec::new(), options)
}

pub fn diff(ctx: &Context, path: &Path, select: Select<'_>, json: bool) -> Result<(), CliError> {
    if select.group.is_some() {
        return Err(CliError::Usage(
            "`diff` compares one local file with one target; use it per profile, or `drift --group` across hosts"
                .to_string(),
        ));
    }

    let text = fs::read_to_string(path)?;
    warn_permissions(path);

    let local = EnvFile::parse(&text);
    let target = ctx.target(select.target)?;
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Keys { target })
    })?;

    let remote = expect_keys(response)?;
    let report = diff_envs(&local, &remote);

    if json {
        return print_json(&serde_json::json!({
            "same": report.same,
            "changed": report.changed,
            "only_local": report.only_local,
            "only_remote": report.only_remote,
        }));
    }

    println!("same: {}", report.same);
    for key in &report.changed {
        println!("changed: {key}");
    }
    for key in &report.only_local {
        println!("only local: {key}");
    }
    for key in &report.only_remote {
        println!("only remote: {key}");
    }
    Ok(())
}

pub fn generate(
    ctx: &Context,
    key: &str,
    bytes: u32,
    encoding: Encoding,
    reveal: bool,
    select: Select<'_>,
    json: bool,
) -> Result<(), CliError> {
    // `gen --group` 必须只生成一次再扇出，否则各节点的 JWT_SECRET 会不一致。
    if select.group.is_some() {
        if reveal && json {
            return Err(CliError::Usage(
                "--reveal with --group prints the value on its own line; do not combine with --json"
                    .to_string(),
            ));
        }
        let value = secret::generate(bytes, encoding)?;
        let mut set = BTreeMap::new();
        set.insert(key.to_string(), value.clone());
        mutate(
            ctx,
            set,
            Vec::new(),
            MutateOptions {
                select,
                dry_run: false,
                expect_rev: None,
                json,
            },
        )?;
        if reveal {
            println!("{value}");
        }
        return Ok(());
    }

    let target = ctx.target(select.target)?;
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Generate {
            target,
            key: key.to_string(),
            bytes,
            encoding,
            reveal,
        })
    })?;

    match response {
        Response::Generated {
            target,
            key,
            rev_before,
            rev_after,
            value,
        } => {
            if json {
                return print_json(&serde_json::json!({
                    "target": target,
                    "key": key,
                    "rev_before": rev_before,
                    "rev_after": rev_after,
                    "value": value,
                }));
            }
            match value {
                Some(value) => {
                    println!("{value}");
                    eprintln!(
                        "generated {key} on {target} (rev {rev_before} -> {rev_after})"
                    );
                }
                None => println!(
                    "generated {key} on {target} (rev {rev_before} -> {rev_after}); value not revealed"
                ),
            }
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}

pub fn versions(ctx: &Context, select: Select<'_>, json: bool) -> Result<(), CliError> {
    if select.group.is_some() {
        return Err(CliError::Usage(
            "`versions` operates on one target; run it per profile".to_string(),
        ));
    }

    let target = ctx.target(select.target)?;
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Versions { target })
    })?;

    let versions = match response {
        Response::Versions { versions, .. } => versions,
        other => return Err(unexpected(other)),
    };

    if json {
        return print_json(&serde_json::to_value(&versions)?);
    }

    if versions.is_empty() {
        println!("(no snapshots yet)");
    }
    for version in versions {
        println!("{}\t{} bytes", version.version, version.size);
    }
    Ok(())
}

pub fn rollback(
    ctx: &Context,
    to: u64,
    select: Select<'_>,
    yes: bool,
    json: bool,
) -> Result<(), CliError> {
    if select.group.is_some() {
        return Err(CliError::Usage(
            "`rollback` operates on one target; run it per profile".to_string(),
        ));
    }

    let target = ctx.target(select.target)?;

    if !yes {
        let answer = tty::read_line(&format!("rollback {target} to rev {to}? [y/N] "))?;
        if !matches!(answer.as_str(), "y" | "Y" | "yes" | "YES") {
            println!("canceled");
            return Ok(());
        }
    }

    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Rollback {
            target,
            version: to,
        })
    })?;

    match response {
        Response::RolledBack {
            target,
            path,
            rev_before,
            rev_after,
            version,
        } => {
            if json {
                return print_json(&serde_json::json!({
                    "target": target,
                    "path": path,
                    "restored_version": version,
                    "rev_before": rev_before,
                    "rev_after": rev_after,
                }));
            }
            println!("rolled back {path} to rev {version} (new rev {rev_before} -> {rev_after})");
            println!("  note: reload your service to apply the new values");
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}

pub fn drift(
    ctx: &Context,
    group: &str,
    target_flag: Option<&str>,
    check: bool,
    json: bool,
) -> Result<(), CliError> {
    let members = ctx.group(group, target_flag)?;
    if members.len() < 2 {
        println!("group {group:?} has fewer than 2 members; nothing to compare");
        return Ok(());
    }

    let mut cache = PassphraseCache::default();
    let mut snapshots: Vec<(String, BTreeMap<String, String>)> = Vec::new();

    for member in &members {
        let passphrase = cache.get(&member.name, &member.profile)?;
        let response = transport::with_session(&member.profile, passphrase, |session| {
            session.request(&Request::Keys {
                target: member.target.clone(),
            })
        })?;
        let keys = expect_keys(response)?;
        let hashes = keys
            .into_iter()
            .map(|key| (key.name, key.value_hash8))
            .collect();
        snapshots.push((member.name.clone(), hashes));
    }

    let (baseline_name, baseline) = &snapshots[0];
    let mut reports = Vec::new();
    for (name, hashes) in &snapshots[1..] {
        let report = compare_hashes(baseline, hashes);
        if !report.is_empty() {
            reports.push((name.clone(), report));
        }
    }

    if json {
        let payload: Vec<serde_json::Value> = reports
            .iter()
            .map(|(name, report)| {
                serde_json::json!({
                    "member": name,
                    "missing": report.missing,
                    "changed": report.changed,
                    "extra": report.extra,
                })
            })
            .collect();
        print_json(&serde_json::json!({
            "baseline": baseline_name,
            "drift": payload,
        }))?;
    } else {
        println!("baseline: {baseline_name}");
        for (name, report) in &reports {
            println!("[{name}] {}", report.describe());
        }
        if reports.is_empty() {
            println!("consistent across {} members", members.len());
        }
    }

    if check && !reports.is_empty() {
        return Err(CliError::Usage(format!(
            "drift detected across {} member(s)",
            reports.len()
        )));
    }
    Ok(())
}

pub fn doctor(ctx: &Context, json: bool) -> Result<(), CliError> {
    let mut issues = Vec::new();
    let mut notes = Vec::new();

    let path = config::config_path();
    match fs::metadata(&path) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                issues.push(format!(
                    "config {} mode {mode:04o} should be 0600",
                    path.display()
                ));
            } else {
                notes.push(format!("config {} mode {mode:04o}", path.display()));
            }
        }
        Err(_) => issues.push(format!("config {} does not exist", path.display())),
    }

    notes.push(format!(
        "profile {} -> {}@{}",
        ctx.profile_name, ctx.profile.key, ctx.profile.ssh_host
    ));

    let passphrase = prompt_passphrase(ctx)?;
    let statuses = transport::with_session(&ctx.profile, &passphrase, |session| {
        let targets = match session.request(&Request::Targets)? {
            Response::Targets { targets } => targets,
            other => return Err(unexpected(other)),
        };

        let mut statuses = Vec::new();
        for target in &targets {
            let status = match session.request(&Request::Inspect {
                target: target.id.clone(),
            })? {
                Response::Inspected { status } => status,
                other => return Err(unexpected(other)),
            };
            statuses.push(status);
        }
        Ok(statuses)
    })?;

    notes.push(format!("server reachable, {} target(s)", statuses.len()));

    for status in &statuses {
        if !status.exists {
            issues.push(format!(
                "target {} file is missing: {}",
                status.target, status.path
            ));
            continue;
        }
        if let Some(mode) = status.mode {
            if mode != status.expected_mode {
                issues.push(format!(
                    "target {} mode {mode:04o} != expected {:04o}",
                    status.target, status.expected_mode
                ));
            }
        }
    }

    if json {
        print_json(&serde_json::json!({
            "profile": ctx.profile_name,
            "statuses": statuses,
            "notes": notes,
            "issues": issues,
        }))?;
    } else {
        println!(
            "profile: {} ({}@{})",
            ctx.profile_name, ctx.profile.key, ctx.profile.ssh_host
        );
        for note in &notes {
            println!("ok: {note}");
        }
        for status in &statuses {
            println!(
                "target {}: rev={} path={} mode={} (expected {:04o})",
                status.target,
                status.rev,
                status.path,
                status
                    .mode
                    .map(|mode| format!("{mode:04o}"))
                    .unwrap_or_else(|| "-".to_string()),
                status.expected_mode
            );
        }
        for issue in &issues {
            println!("issue: {issue}");
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "doctor found {} issue(s)",
            issues.len()
        )))
    }
}

fn mutate(
    ctx: &Context,
    set: BTreeMap<String, String>,
    unset: Vec<String>,
    options: MutateOptions<'_>,
) -> Result<(), CliError> {
    if let Some(group) = options.select.group {
        return mutate_group(ctx, group, set, unset, options);
    }

    let target = ctx.target(options.select.target)?;
    let passphrase = prompt_passphrase(ctx)?;
    let response = transport::with_session(&ctx.profile, &passphrase, move |session| {
        session.request(&Request::Mutate {
            target,
            set,
            unset,
            dry_run: options.dry_run,
            expect_rev: options.expect_rev,
        })
    })?;

    print_mutation(&response, None, options.json)
}

fn mutate_group(
    ctx: &Context,
    group: &str,
    set: BTreeMap<String, String>,
    unset: Vec<String>,
    options: MutateOptions<'_>,
) -> Result<(), CliError> {
    let members = ctx.group(group, options.select.target)?;
    let mut cache = PassphraseCache::default();

    // 预检：任何一台失败都不写任何一台。
    if !options.dry_run {
        for member in &members {
            let passphrase = cache.get(&member.name, &member.profile)?;
            let response = transport::with_session(&member.profile, passphrase, |session| {
                session.request(&Request::Mutate {
                    target: member.target.clone(),
                    set: set.clone(),
                    unset: unset.clone(),
                    dry_run: true,
                    expect_rev: options.expect_rev,
                })
            })?;
            if !matches!(response, Response::Mutated { .. }) {
                return Err(unexpected(response));
            }
        }
    }

    let mut failures = Vec::new();
    for member in &members {
        let passphrase = cache.get(&member.name, &member.profile)?;
        let response = transport::with_session(&member.profile, passphrase, |session| {
            session.request(&Request::Mutate {
                target: member.target.clone(),
                set: set.clone(),
                unset: unset.clone(),
                dry_run: options.dry_run,
                expect_rev: options.expect_rev,
            })
        });

        match response {
            Ok(response) => print_mutation(&response, Some(&member.name), options.json)?,
            Err(error) => {
                eprintln!("[{}] failed: {error}", member.name);
                failures.push(member.name.clone());
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(CliError::Server(format!(
            "{} of {} members failed: {}",
            failures.len(),
            members.len(),
            failures.join(", ")
        )))
    }
}

fn print_mutation(response: &Response, member: Option<&str>, json: bool) -> Result<(), CliError> {
    let Response::Mutated {
        target,
        path,
        rev_before,
        rev_after,
        changed,
        removed,
        deduplicated,
        dry_run,
    } = response
    else {
        return Err(CliError::Unexpected(format!(
            "expected mutated, got {response:?}"
        )));
    };

    if json {
        return print_json(&serde_json::json!({
            "member": member,
            "target": target,
            "path": path,
            "rev_before": rev_before,
            "rev_after": rev_after,
            "changed": changed,
            "removed": removed,
            "deduplicated": deduplicated,
            "dry_run": dry_run,
        }));
    }

    let prefix = member.map(|name| format!("[{name}] ")).unwrap_or_default();

    if changed.is_empty() && removed.is_empty() {
        println!("{prefix}no changes ({target}, rev {rev_before})");
        return Ok(());
    }

    let action = if *dry_run { "plan" } else { "wrote" };
    println!("{prefix}{action} {path} (rev {rev_before} -> {rev_after})");
    if !changed.is_empty() {
        println!("{prefix}  changed: {}", changed.join(", "));
    }
    if !removed.is_empty() {
        println!("{prefix}  removed: {}", removed.join(", "));
    }
    if *deduplicated > 0 {
        println!("{prefix}  deduplicated: {deduplicated} line(s)");
    }
    if !*dry_run {
        println!("{prefix}  note: reload your service to apply the new values");
    }
    Ok(())
}

fn read_value(key: &str, from_stdin: bool) -> Result<Zeroizing<String>, CliError> {
    if from_stdin {
        let mut buffer = String::new();
        std::io::stdin().read_to_string(&mut buffer)?;
        let trimmed = buffer.trim_end_matches(['\r', '\n']).to_string();
        buffer.zeroize();
        Ok(Zeroizing::new(trimmed))
    } else {
        Ok(tty::read_secret(&format!("value for {key}: "))?)
    }
}

fn prompt_passphrase(ctx: &Context) -> Result<Zeroizing<String>, CliError> {
    prompt_for(&ctx.profile_name, &ctx.profile)
}

fn prompt_for(profile_name: &str, profile: &Profile) -> Result<Zeroizing<String>, CliError> {
    #[cfg(debug_assertions)]
    if let Some(passphrase) = test_passphrase() {
        return Ok(passphrase);
    }

    tty::read_secret(&format!(
        "passphrase for {} ({}@{}): ",
        profile_name, profile.key, profile.ssh_host
    ))
    .map_err(|error| CliError::Usage(format!("cannot read passphrase from /dev/tty: {error}")))
}

fn read_new_passphrase() -> Result<Zeroizing<String>, CliError> {
    #[cfg(debug_assertions)]
    if let Some(passphrase) = test_passphrase() {
        return Ok(passphrase);
    }

    let first = tty::read_secret("passphrase: ")?;
    let confirmation = tty::read_secret("repeat passphrase: ")?;
    if *first != *confirmation {
        return Err(CliError::Usage("passphrases do not match".to_string()));
    }
    Ok(first)
}

/// 仅 debug 构建可见，便于 e2e 测试；release 构建中不存在。
#[cfg(debug_assertions)]
fn test_passphrase() -> Option<Zeroizing<String>> {
    std::env::var("PUSH_ENV_TEST_PASSPHRASE")
        .ok()
        .map(Zeroizing::new)
}

#[derive(Default)]
struct PassphraseCache {
    entries: BTreeMap<String, Zeroizing<String>>,
}

impl PassphraseCache {
    /// 同一个 key 在一个命令里只输入一次口令。
    fn get(&mut self, profile_name: &str, profile: &Profile) -> Result<&str, CliError> {
        if !self.entries.contains_key(&profile.key) {
            let passphrase = prompt_for(profile_name, profile)?;
            self.entries.insert(profile.key.clone(), passphrase);
        }
        Ok(self
            .entries
            .get(&profile.key)
            .expect("inserted above")
            .as_str())
    }
}

fn expect_keys(response: Response) -> Result<Vec<KeyInfo>, CliError> {
    match response {
        Response::Keys { keys, .. } => Ok(keys),
        other => Err(unexpected(other)),
    }
}

fn print_keys(keys: &[KeyInfo]) {
    if keys.is_empty() {
        println!("  (empty)");
        return;
    }
    for key in keys {
        println!("  {}\t{}", key.name, key.value_hash8);
    }
}

fn warn_permissions(path: &Path) {
    if let Ok(metadata) = fs::metadata(path) {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            eprintln!(
                "warning: {} is accessible by others (mode {mode:04o}); consider chmod 600",
                path.display()
            );
        }
    }
}

fn print_json(value: &serde_json::Value) -> Result<(), CliError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn unexpected(response: Response) -> CliError {
    CliError::Unexpected(format!("{response:?}"))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DiffReport {
    pub only_local: Vec<String>,
    pub only_remote: Vec<String>,
    pub changed: Vec<String>,
    pub same: usize,
}

/// 比较本地文件与远端 key 列表。只使用 key 名与 `value_hash8`，永远拿不到值。
fn diff_envs(local: &EnvFile, remote: &[KeyInfo]) -> DiffReport {
    let remote_hashes: BTreeMap<&str, &str> = remote
        .iter()
        .map(|info| (info.name.as_str(), info.value_hash8.as_str()))
        .collect();

    let mut only_local = Vec::new();
    let mut changed = Vec::new();
    let mut same = 0usize;

    for key in local.keys() {
        match remote_hashes.get(key) {
            None => only_local.push(key.to_string()),
            Some(hash) => {
                let local_hash = local.value_hash8(key).unwrap_or_default();
                if local_hash.as_str() == *hash {
                    same += 1;
                } else {
                    changed.push(key.to_string());
                }
            }
        }
    }

    let local_keys: BTreeSet<&str> = local.keys().into_iter().collect();
    let only_remote = remote
        .iter()
        .filter(|info| !local_keys.contains(info.name.as_str()))
        .map(|info| info.name.clone())
        .collect();

    DiffReport {
        only_local,
        only_remote,
        changed,
        same,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DriftReport {
    /// 基线有、该成员没有。
    pub missing: Vec<String>,
    /// key 都在但哈希不同。
    pub changed: Vec<String>,
    /// 该成员多出来的 key。
    pub extra: Vec<String>,
}

impl DriftReport {
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.changed.is_empty() && self.extra.is_empty()
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.missing.is_empty() {
            parts.push(format!("missing: {}", self.missing.join(", ")));
        }
        if !self.changed.is_empty() {
            parts.push(format!("changed: {}", self.changed.join(", ")));
        }
        if !self.extra.is_empty() {
            parts.push(format!("extra: {}", self.extra.join(", ")));
        }
        parts.join("; ")
    }
}

fn compare_hashes(
    baseline: &BTreeMap<String, String>,
    other: &BTreeMap<String, String>,
) -> DriftReport {
    let mut report = DriftReport::default();

    for (key, hash) in baseline {
        match other.get(key) {
            None => report.missing.push(key.clone()),
            Some(other_hash) if other_hash != hash => report.changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in other.keys() {
        if !baseline.contains_key(key) {
            report.extra.push(key.clone());
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_all_categories() {
        let local = EnvFile::parse("A=1\nB=2\nONLY_LOCAL=x\n");
        let remote = vec![
            KeyInfo {
                name: "A".to_string(),
                value_hash8: local.value_hash8("A").unwrap(),
            },
            KeyInfo {
                name: "B".to_string(),
                value_hash8: "deadbeef".to_string(),
            },
            KeyInfo {
                name: "ONLY_REMOTE".to_string(),
                value_hash8: "cafebabe".to_string(),
            },
        ];

        let report = diff_envs(&local, &remote);
        assert_eq!(report.same, 1);
        assert_eq!(report.changed, vec!["B"]);
        assert_eq!(report.only_local, vec!["ONLY_LOCAL"]);
        assert_eq!(report.only_remote, vec!["ONLY_REMOTE"]);
    }

    #[test]
    fn diff_with_empty_remote_reports_everything_local() {
        let local = EnvFile::parse("A=1\nB=2\n");
        let report = diff_envs(&local, &[]);
        assert_eq!(report.only_local, vec!["A", "B"]);
        assert!(report.changed.is_empty());
        assert_eq!(report.same, 0);
    }

    #[test]
    fn compare_hashes_reports_drift() {
        let baseline = BTreeMap::from([
            ("A".to_string(), "11111111".to_string()),
            ("B".to_string(), "22222222".to_string()),
        ]);
        let other = BTreeMap::from([
            ("A".to_string(), "11111111".to_string()),
            ("B".to_string(), "33333333".to_string()),
            ("C".to_string(), "44444444".to_string()),
        ]);

        let report = compare_hashes(&baseline, &other);
        assert_eq!(report.changed, vec!["B"]);
        assert_eq!(report.extra, vec!["C"]);
        assert!(report.missing.is_empty());
        assert!(!report.is_empty());
    }

    #[test]
    fn compare_hashes_identical_is_empty() {
        let baseline = BTreeMap::from([("A".to_string(), "1".to_string())]);
        assert!(compare_hashes(&baseline, &baseline).is_empty());
    }
}
