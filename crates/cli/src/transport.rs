//! SSH 传输与客户端会话。
//!
//! 直接用系统 `ssh` 子进程：`~/.ssh/config` 的跳板机、端口、密钥、2FA、
//! known_hosts 全部复用，CLI 不自己实现 SSH。

use std::io::{BufReader, Read, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

use push_env_core::auth::{self, KdfParams};
use push_env_core::codec::{b64_decode, b64_encode};
use push_env_core::framing;
use push_env_core::protocol::{ErrorCode, Request, Response, CLIENT_VERSION};

use crate::config::Profile;
use crate::error::CliError;

pub struct Session<R: Read, W: Write> {
    reader: R,
    writer: W,
}

impl<R: Read, W: Write> Session<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    /// 读取魔数 → Hello → 挑战 → 签名 → AuthOk。
    pub fn handshake(&mut self, key_id: &str, passphrase: &str) -> Result<(), CliError> {
        framing::read_magic(&mut self.reader)?;
        framing::write_json(
            &mut self.writer,
            &Request::Hello {
                v: CLIENT_VERSION,
                key: key_id.to_string(),
            },
        )?;

        let (salt, m, t, p, nonce) = match self.read_response()? {
            Response::Challenge {
                salt,
                m,
                t,
                p,
                nonce,
            } => (salt, m, t, p, nonce),
            other => {
                return Err(CliError::Unexpected(format!(
                    "expected challenge, got {other:?}"
                )))
            }
        };

        let params = KdfParams::from_wire(m, t, p)?;
        let salt = b64_decode(&salt)?;
        let nonce = b64_decode(&nonce)?;

        let signing = auth::derive_signing_key(passphrase, &salt, params)?;
        let proof = auth::sign_proof(&signing, key_id, &nonce);

        framing::write_json(
            &mut self.writer,
            &Request::Auth {
                proof: b64_encode(&proof),
            },
        )?;

        match self.read_response()? {
            Response::AuthOk { .. } => Ok(()),
            other => Err(CliError::Unexpected(format!(
                "expected auth_ok, got {other:?}"
            ))),
        }
    }

    pub fn request(&mut self, request: &Request) -> Result<Response, CliError> {
        framing::write_json(&mut self.writer, request)?;
        self.read_response()
    }

    fn read_response(&mut self) -> Result<Response, CliError> {
        let response = framing::read_json::<_, Response>(&mut self.reader)?
            .ok_or_else(|| CliError::Transport("connection closed by server".to_string()))?;

        match response {
            Response::Error { code, message } => Err(map_error(code, message)),
            other => Ok(other),
        }
    }
}

/// 建立 SSH 会话，执行 `action`，然后关闭连接并回收子进程。
pub fn with_session<T>(
    profile: &Profile,
    passphrase: &str,
    action: impl FnOnce(&mut Session<BufReader<ChildStdout>, ChildStdin>) -> Result<T, CliError>,
) -> Result<T, CliError> {
    let mut command = Command::new("ssh");
    command
        .arg("-T")
        .arg("-o")
        .arg("BatchMode=no")
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg(&profile.ssh_host);

    if let Some(remote_command) = &profile.ssh_command {
        command.arg(remote_command);
    }

    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = command
        .spawn()
        .map_err(|error| CliError::Transport(format!("failed to run ssh: {error}")))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| CliError::Transport("ssh stdin is unavailable".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CliError::Transport("ssh stdout is unavailable".to_string()))?;

    let mut session = Session::new(BufReader::new(stdout), stdin);
    let result = session
        .handshake(&profile.key, passphrase)
        .and_then(|()| action(&mut session));

    drop(session);
    let _ = child.wait();
    result
}

pub(crate) fn map_error(code: ErrorCode, message: String) -> CliError {
    match code {
        ErrorCode::AuthFailed | ErrorCode::UnknownKey => CliError::Authentication,
        ErrorCode::Conflict => CliError::Conflict(message),
        ErrorCode::NotFound => CliError::NotFound(message),
        other => CliError::Server(format!("{other:?}: {message}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use push_env_core::auth::{NONCE_LEN, SALT_LEN};

    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams {
            mem_kib: 8,
            time: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn handshake_signs_the_server_challenge() {
        let salt = [7u8; SALT_LEN];
        let nonce = [9u8; NONCE_LEN];
        let params = fast_params();

        let mut server_stream = Vec::new();
        framing::write_magic(&mut server_stream).unwrap();
        framing::write_json(
            &mut server_stream,
            &Response::Challenge {
                salt: b64_encode(&salt),
                m: params.mem_bytes(),
                t: params.time,
                p: params.parallelism,
                nonce: b64_encode(&nonce),
            },
        )
        .unwrap();
        framing::write_json(
            &mut server_stream,
            &Response::AuthOk {
                key: "alice".to_string(),
            },
        )
        .unwrap();
        framing::write_json(&mut server_stream, &Response::Targets { targets: vec![] }).unwrap();

        let mut reader = Cursor::new(server_stream);
        let mut writer = Vec::new();
        {
            let mut session = Session::new(&mut reader, &mut writer);
            session.handshake("alice", "passphrase").unwrap();
            let response = session.request(&Request::Targets).unwrap();
            assert!(matches!(response, Response::Targets { .. }));
        }

        let mut client_stream = Cursor::new(writer);
        let hello: Request = framing::read_json(&mut client_stream).unwrap().unwrap();
        assert_eq!(
            hello,
            Request::Hello {
                v: CLIENT_VERSION,
                key: "alice".to_string()
            }
        );

        let Request::Auth { proof } = framing::read_json::<_, Request>(&mut client_stream)
            .unwrap()
            .unwrap()
        else {
            panic!("expected auth request");
        };
        let proof = b64_decode(&proof).unwrap();
        let signing = auth::derive_signing_key("passphrase", &salt, params).unwrap();
        auth::verify_proof(&signing.verifying_key(), "alice", &nonce, &proof).unwrap();
    }

    #[test]
    fn auth_failure_maps_to_exit_code_two() {
        let params = fast_params();
        let mut stream = Vec::new();
        framing::write_magic(&mut stream).unwrap();
        framing::write_json(
            &mut stream,
            &Response::Challenge {
                salt: b64_encode(&[1u8; SALT_LEN]),
                m: params.mem_bytes(),
                t: params.time,
                p: params.parallelism,
                nonce: b64_encode(&[2u8; NONCE_LEN]),
            },
        )
        .unwrap();
        framing::write_json(
            &mut stream,
            &Response::error(ErrorCode::AuthFailed, "bad proof"),
        )
        .unwrap();

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let mut session = Session::new(&mut reader, &mut writer);
        let error = session.handshake("alice", "wrong").unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }
}
