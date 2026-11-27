use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use push_env_core::config::ServerConfig;
use push_env_server::server::Server;

#[derive(Debug, Parser)]
#[command(
    name = "push-env-server",
    version,
    about = "push-env 服务器侧写入程序（通过 SSH forced command 调用）"
)]
struct Args {
    /// 配置文件路径。
    #[arg(long, default_value = "/etc/push-env/server.toml")]
    config: PathBuf,

    /// 以 stdio 协议模式运行（由 sshd 的 forced command 传入）。
    #[arg(long)]
    stdio: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    let config = match ServerConfig::load(&args.config) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("push-env-server: {error}");
            return ExitCode::FAILURE;
        }
    };

    if !args.stdio {
        eprintln!(
            "push-env-server: only --stdio mode is supported; it is meant to run as an SSH forced command"
        );
        return ExitCode::from(2);
    }

    let mut server = Server::new(config);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let remote = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|value| value.split_whitespace().next().map(str::to_string));

    match server.run_session(&mut reader, &mut writer, remote.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("push-env-server: {error}");
            ExitCode::FAILURE
        }
    }
}
