//! `push-env` 开发者侧 CLI。

mod commands;
mod config;
mod error;
mod transport;
mod tty;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use push_env_core::protocol::Encoding;

use crate::commands::{MutateOptions, Select};
use crate::config::Context;
use crate::error::CliError;

#[derive(Debug, Parser)]
#[command(
    name = "push-env",
    version,
    about = "把密钥从本地文件 / git / CI 搬进服务器上的 env 文件"
)]
struct Cli {
    /// 指定 profile（优先于 PUSH_ENV_PROFILE 与 default_profile）。
    #[arg(long, global = true)]
    profile: Option<String>,

    /// 以 JSON 输出结果。
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 生成密钥登记块（只含公钥，可安全分享）。
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// 管理连接 profile。
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// 设置默认 profile。
    Use { name: String },
    /// 列出服务器上已配置的 target。
    Targets,
    /// 列出 key 名与值哈希（不含值）。
    Keys {
        #[arg(long)]
        target: Option<String>,
        /// 对所有 group 成员执行。
        #[arg(long)]
        group: Option<String>,
    },
    /// 写入或更新一个 key。值从 tty 隐藏输入或 --stdin 读取。
    Set {
        key: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        group: Option<String>,
        /// 从标准输入读取值（脚本用）。
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        expect_rev: Option<u64>,
    },
    /// 删除一个 key。
    Unset {
        key: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        expect_rev: Option<u64>,
    },
    /// 用本地 .env 文件批量写入（只 upsert，不删除远端多余 key）。
    Import {
        #[arg(long)]
        from_file: PathBuf,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        expect_rev: Option<u64>,
    },
    /// 服务端生成随机值并写入。
    Gen {
        key: String,
        #[arg(long, default_value_t = 32)]
        bytes: u32,
        #[arg(long, value_enum, default_value = "base64url")]
        encoding: EncodingArg,
        /// 把生成的值打印出来（还需服务端 target 开启 allow_read）。
        #[arg(long)]
        reveal: bool,
        #[arg(long)]
        target: Option<String>,
        /// 生成一次，扇出到所有成员（保证各节点值一致）。
        #[arg(long)]
        group: Option<String>,
    },
    /// 列出历史快照版本。
    Versions {
        #[arg(long)]
        target: Option<String>,
    },
    /// 回滚到某个快照版本。
    Rollback {
        #[arg(long = "to")]
        to: u64,
        #[arg(long)]
        target: Option<String>,
        /// 跳过确认提示。
        #[arg(long)]
        yes: bool,
    },
    /// 比较一组主机的 key 集合与值哈希。
    Drift {
        #[arg(long)]
        group: String,
        #[arg(long)]
        target: Option<String>,
        /// 发现漂移时以非零退出码结束（CI 门禁）。
        #[arg(long)]
        check: bool,
    },
    /// 自检：配置文件权限、连接、target 文件状态。
    Doctor,
    /// 与本地 .env 文件比较 key 集合与值哈希。
    Diff {
        file: PathBuf,
        #[arg(long)]
        target: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// 输入口令并输出 `[[keys]]` 配置块。
    New { id: String },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// 新增一个连接 profile。
    Add {
        name: String,
        #[arg(long)]
        ssh: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        ssh_command: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// 列出 profile。
    List,
    /// 删除 profile。
    Remove { name: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EncodingArg {
    #[value(name = "base64url")]
    Base64Url,
    Hex,
    Alnum,
}

impl From<EncodingArg> for Encoding {
    fn from(value: EncodingArg) -> Self {
        match value {
            EncodingArg::Base64Url => Encoding::Base64Url,
            EncodingArg::Hex => Encoding::Hex,
            EncodingArg::Alnum => Encoding::Alnum,
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("push-env: {error}");
        std::process::exit(error.exit_code());
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Key { command } => match command {
            KeyCommand::New { id } => commands::key_new(&id),
        },
        Command::Profile { command } => match command {
            ProfileCommand::Add {
                name,
                ssh,
                key,
                target,
                ssh_command,
                force,
            } => commands::profile_add(&name, ssh, key, target, ssh_command, force),
            ProfileCommand::List => commands::profile_list(),
            ProfileCommand::Remove { name } => commands::profile_remove(&name),
        },
        Command::Use { name } => commands::use_profile(&name),
        Command::Targets => commands::targets(&context(cli.profile.as_deref())?, cli.json),
        Command::Keys { target, group } => commands::keys(
            &context(cli.profile.as_deref())?,
            Select {
                target: target.as_deref(),
                group: group.as_deref(),
            },
            cli.json,
        ),
        Command::Set {
            key,
            target,
            group,
            stdin,
            dry_run,
            expect_rev,
        } => commands::set(
            &context(cli.profile.as_deref())?,
            &key,
            stdin,
            MutateOptions {
                select: Select {
                    target: target.as_deref(),
                    group: group.as_deref(),
                },
                dry_run,
                expect_rev,
                json: cli.json,
            },
        ),
        Command::Unset {
            key,
            target,
            group,
            dry_run,
            expect_rev,
        } => commands::unset(
            &context(cli.profile.as_deref())?,
            &key,
            MutateOptions {
                select: Select {
                    target: target.as_deref(),
                    group: group.as_deref(),
                },
                dry_run,
                expect_rev,
                json: cli.json,
            },
        ),
        Command::Import {
            from_file,
            target,
            group,
            dry_run,
            expect_rev,
        } => commands::import(
            &context(cli.profile.as_deref())?,
            &from_file,
            MutateOptions {
                select: Select {
                    target: target.as_deref(),
                    group: group.as_deref(),
                },
                dry_run,
                expect_rev,
                json: cli.json,
            },
        ),
        Command::Gen {
            key,
            bytes,
            encoding,
            reveal,
            target,
            group,
        } => commands::generate(
            &context(cli.profile.as_deref())?,
            &key,
            bytes,
            encoding.into(),
            reveal,
            Select {
                target: target.as_deref(),
                group: group.as_deref(),
            },
            cli.json,
        ),
        Command::Versions { target } => commands::versions(
            &context(cli.profile.as_deref())?,
            Select {
                target: target.as_deref(),
                group: None,
            },
            cli.json,
        ),
        Command::Rollback { to, target, yes } => commands::rollback(
            &context(cli.profile.as_deref())?,
            to,
            Select {
                target: target.as_deref(),
                group: None,
            },
            yes,
            cli.json,
        ),
        Command::Drift {
            group,
            target,
            check,
        } => commands::drift(
            &context(cli.profile.as_deref())?,
            &group,
            target.as_deref(),
            check,
            cli.json,
        ),
        Command::Doctor => commands::doctor(&context(cli.profile.as_deref())?, cli.json),
        Command::Diff { file, target } => commands::diff(
            &context(cli.profile.as_deref())?,
            &file,
            Select {
                target: target.as_deref(),
                group: None,
            },
            cli.json,
        ),
    }
}

fn context(profile: Option<&str>) -> Result<Context, CliError> {
    Ok(Context::load(profile)?)
}
