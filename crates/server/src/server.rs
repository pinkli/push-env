//! 一次 SSH 会话：握手 + 命令循环。

use std::io::{Read, Write};
use std::path::PathBuf;

use push_env_core::auth::{self, KdfParams};
use push_env_core::codec::{b64_decode, b64_encode};
use push_env_core::config::{KeyEntry, ServerConfig, TargetConfig};
use push_env_core::framing::{self, FrameError};
use push_env_core::protocol::{ErrorCode, Request, Response, TargetInfo, CLIENT_VERSION};

use crate::agent::{self, AgentError, Mutation};
use crate::audit;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub struct Server {
    config: ServerConfig,
    data_dir: PathBuf,
}

impl Server {
    pub fn new(config: ServerConfig) -> Self {
        let data_dir = config.data_dir.clone();
        Self { config, data_dir }
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// 在给定的双向流上跑完一次会话。
    ///
    /// 认证失败时返回 `Ok(())`，但会把 `auth_failed` 写回客户端，
    /// 避免把「认证失败」和「传输故障」混为一谈。
    pub fn run_session<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        remote: Option<&str>,
    ) -> Result<(), SessionError> {
        framing::write_magic(writer)?;

        let (version, key_id) = match framing::read_json::<_, Request>(reader)? {
            Some(Request::Hello { v, key }) => (v, key),
            Some(_) => return Err(SessionError::Protocol("expected hello".to_string())),
            None => return Ok(()),
        };

        if version != CLIENT_VERSION {
            framing::write_json(
                writer,
                &Response::error(
                    ErrorCode::VersionMismatch,
                    format!("server speaks v{CLIENT_VERSION}"),
                ),
            )?;
            return Ok(());
        }

        let entry = self.config.key(&key_id).cloned();
        let params = entry
            .as_ref()
            .and_then(|entry| entry.kdf_params().ok())
            .unwrap_or(KdfParams::DEFAULT);
        // 未知 key 也返回一个「看起来正常」的 challenge，避免枚举账号。
        let salt = entry
            .as_ref()
            .and_then(|entry| entry.salt_bytes().ok())
            .unwrap_or_else(|| vec![0u8; auth::SALT_LEN]);
        let nonce =
            auth::generate_nonce().map_err(|error| SessionError::Internal(error.to_string()))?;

        framing::write_json(
            writer,
            &Response::Challenge {
                salt: b64_encode(&salt),
                m: params.mem_bytes(),
                t: params.time,
                p: params.parallelism,
                nonce: b64_encode(&nonce),
            },
        )?;

        let proof = match framing::read_json::<_, Request>(reader)? {
            Some(Request::Auth { proof }) => proof,
            Some(_) => return Err(SessionError::Protocol("expected auth".to_string())),
            None => return Ok(()),
        };

        if !verify_proof(&entry, &key_id, &nonce, &proof) {
            let record = serde_json::json!({
                "ts": audit::now_rfc3339(),
                "key": key_id,
                "action": "auth",
                "result": "failed",
                "remote": remote,
            });
            let _ = audit::append(&self.data_dir.join("audit.jsonl"), &record);

            framing::write_json(
                writer,
                &Response::error(ErrorCode::AuthFailed, "authentication failed"),
            )?;
            return Ok(());
        }

        framing::write_json(
            writer,
            &Response::AuthOk {
                key: key_id.clone(),
            },
        )?;

        while let Some(request) = framing::read_json::<_, Request>(reader)? {
            let response = self.handle(request, &key_id, remote);
            framing::write_json(writer, &response)?;
        }

        Ok(())
    }

    fn handle(&self, request: Request, actor: &str, remote: Option<&str>) -> Response {
        match request {
            Request::Targets => Response::Targets {
                targets: self
                    .config
                    .targets
                    .iter()
                    .map(|target| TargetInfo {
                        id: target.id.clone(),
                        path: target.path.display().to_string(),
                        format: target.format.as_str().to_string(),
                    })
                    .collect(),
            },
            Request::Keys { target } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                match agent::list_keys(target_config) {
                    Ok(keys) => Response::Keys { target, keys },
                    Err(error) => Response::error(ErrorCode::Io, error.to_string()),
                }
            }
            Request::Mutate {
                target,
                set,
                unset,
                dry_run,
                expect_rev,
            } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                let mutation = Mutation {
                    set,
                    unset,
                    dry_run,
                    expect_rev,
                };
                match agent::mutate(&self.data_dir, target_config, &mutation, actor, remote) {
                    Ok(outcome) => Response::Mutated {
                        target,
                        path: outcome.path.display().to_string(),
                        rev_before: outcome.rev_before,
                        rev_after: outcome.rev_after,
                        changed: outcome.changed,
                        removed: outcome.removed,
                        deduplicated: outcome.deduplicated,
                        dry_run: outcome.dry_run,
                    },
                    Err(error) => agent_error(error),
                }
            }
            Request::Generate {
                target,
                key,
                bytes,
                encoding,
                reveal,
            } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                match agent::generate(
                    &self.data_dir,
                    target_config,
                    &key,
                    bytes,
                    encoding,
                    actor,
                    remote,
                ) {
                    Ok((outcome, value)) => Response::Generated {
                        target,
                        key,
                        rev_before: outcome.rev_before,
                        rev_after: outcome.rev_after,
                        value: if reveal && target_config.allow_read {
                            Some(value)
                        } else {
                            None
                        },
                    },
                    Err(error) => agent_error(error),
                }
            }
            Request::Versions { target } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                match agent::versions(&self.data_dir, target_config) {
                    Ok(versions) => Response::Versions { target, versions },
                    Err(error) => agent_error(error),
                }
            }
            Request::Rollback { target, version } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                match agent::rollback(&self.data_dir, target_config, version, actor, remote) {
                    Ok(outcome) => Response::RolledBack {
                        target,
                        path: outcome.path.display().to_string(),
                        rev_before: outcome.rev_before,
                        rev_after: outcome.rev_after,
                        version: outcome.version,
                    },
                    Err(error) => agent_error(error),
                }
            }
            Request::Inspect { target } => {
                let Some(target_config) = self.target(&target) else {
                    return Response::error(
                        ErrorCode::BadRequest,
                        format!("unknown target: {target}"),
                    );
                };
                match agent::inspect(&self.data_dir, target_config) {
                    Ok(status) => Response::Inspected { status },
                    Err(error) => agent_error(error),
                }
            }
            Request::Hello { .. } | Request::Auth { .. } => {
                Response::error(ErrorCode::BadRequest, "unexpected message")
            }
        }
    }

    fn target(&self, id: &str) -> Option<&TargetConfig> {
        self.config.target(id)
    }
}

fn agent_error(error: AgentError) -> Response {
    match error {
        AgentError::Conflict { expected, actual } => Response::error(
            ErrorCode::Conflict,
            format!("revision conflict: expected {expected}, actual {actual}"),
        ),
        AgentError::KeyNotAllowed(key) => {
            Response::error(ErrorCode::Forbidden, format!("key not allowed: {key}"))
        }
        AgentError::VersionNotFound(version) => Response::error(
            ErrorCode::NotFound,
            format!("snapshot version not found: {version}"),
        ),
        AgentError::Env(push_env_core::envfile::EnvError::InvalidKey(key)) => {
            Response::error(ErrorCode::BadRequest, format!("invalid key: {key}"))
        }
        AgentError::Config(message) => Response::error(ErrorCode::BadRequest, message),
        other => Response::error(ErrorCode::Io, other.to_string()),
    }
}

fn verify_proof(entry: &Option<KeyEntry>, key_id: &str, nonce: &[u8], proof: &str) -> bool {
    let Some(entry) = entry else {
        return false;
    };
    let Ok(verifying) = entry.verifying_key() else {
        return false;
    };
    let Ok(proof) = b64_decode(proof) else {
        return false;
    };
    auth::verify_proof(&verifying, key_id, nonce, &proof).is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use push_env_core::envfile::Format;

    use super::*;

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let app_env = dir.path().join("app.env");
        fs::write(&app_env, "A=1\n").unwrap();
        (dir, app_env)
    }

    fn build_server(dir: &std::path::Path, app_env: &std::path::Path) -> Server {
        let registration = auth::register_key(
            "passphrase",
            KdfParams {
                mem_kib: 8,
                time: 1,
                parallelism: 1,
            },
        )
        .unwrap();
        let entry = KeyEntry::from_registration("alice", &registration);

        Server::new(ServerConfig {
            data_dir: dir.join("state"),
            keys: vec![entry],
            targets: vec![TargetConfig {
                id: "app".to_string(),
                path: app_env.to_path_buf(),
                format: Format::Dotenv,
                mode: "0640".to_string(),
                allowed_keys: vec!["*".to_string()],
                allow_read: false,
                keep_versions: 5,
            }],
        })
    }

    fn authenticate(
        client_reader: &mut os_pipe::PipeReader,
        client_writer: &mut os_pipe::PipeWriter,
        key_id: &str,
        passphrase: &str,
    ) {
        framing::write_json(
            client_writer,
            &Request::Hello {
                v: CLIENT_VERSION,
                key: key_id.to_string(),
            },
        )
        .unwrap();

        let (salt, m, t, p, nonce) = match framing::read_json::<_, Response>(client_reader)
            .unwrap()
            .unwrap()
        {
            Response::Challenge {
                salt,
                m,
                t,
                p,
                nonce,
            } => (salt, m, t, p, nonce),
            other => panic!("unexpected response: {other:?}"),
        };

        let params = KdfParams::from_wire(m, t, p).unwrap();
        let salt = b64_decode(&salt).unwrap();
        let nonce = b64_decode(&nonce).unwrap();
        let signing = auth::derive_signing_key(passphrase, &salt, params).unwrap();
        let proof = auth::sign_proof(&signing, key_id, &nonce);

        framing::write_json(
            client_writer,
            &Request::Auth {
                proof: b64_encode(&proof),
            },
        )
        .unwrap();

        assert_eq!(
            framing::read_json::<_, Response>(client_reader).unwrap(),
            Some(Response::AuthOk {
                key: key_id.to_string()
            })
        );
    }

    fn start(
        server: Server,
    ) -> (
        os_pipe::PipeReader,
        os_pipe::PipeWriter,
        std::thread::JoinHandle<Result<(), SessionError>>,
    ) {
        let (server_reader, client_writer) = os_pipe::pipe().unwrap();
        let (client_reader, server_writer) = os_pipe::pipe().unwrap();

        let handle = std::thread::spawn(move || {
            let mut server = server;
            let mut reader = server_reader;
            let mut writer = server_writer;
            server.run_session(&mut reader, &mut writer, Some("10.0.0.9"))
        });

        (client_reader, client_writer, handle)
    }

    #[test]
    fn handshake_and_mutate_over_pipes() {
        let (dir, app_env) = setup();
        let server = build_server(dir.path(), &app_env);

        let (mut client_reader, mut client_writer, handle) = start(server);
        framing::read_magic(&mut client_reader).unwrap();
        authenticate(
            &mut client_reader,
            &mut client_writer,
            "alice",
            "passphrase",
        );

        framing::write_json(
            &mut client_writer,
            &Request::Mutate {
                target: "app".to_string(),
                set: BTreeMap::from([("B".to_string(), "2".to_string())]),
                unset: Vec::new(),
                dry_run: false,
                expect_rev: None,
            },
        )
        .unwrap();

        match framing::read_json::<_, Response>(&mut client_reader)
            .unwrap()
            .unwrap()
        {
            Response::Mutated {
                rev_before,
                rev_after,
                changed,
                dry_run,
                ..
            } => {
                assert_eq!(rev_before, 0);
                assert_eq!(rev_after, 1);
                assert_eq!(changed, vec!["B"]);
                assert!(!dry_run);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        framing::write_json(
            &mut client_writer,
            &Request::Keys {
                target: "app".to_string(),
            },
        )
        .unwrap();

        match framing::read_json::<_, Response>(&mut client_reader)
            .unwrap()
            .unwrap()
        {
            Response::Keys { keys, .. } => {
                let names: Vec<&str> = keys.iter().map(|key| key.name.as_str()).collect();
                assert_eq!(names, vec!["A", "B"]);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        drop(client_writer);
        handle.join().unwrap().unwrap();

        assert_eq!(fs::read_to_string(&app_env).unwrap(), "A=1\nB=2\n");
    }

    #[test]
    fn wrong_passphrase_is_rejected_and_file_untouched() {
        let (dir, app_env) = setup();
        let server = build_server(dir.path(), &app_env);

        let (mut client_reader, mut client_writer, handle) = start(server);
        framing::read_magic(&mut client_reader).unwrap();

        framing::write_json(
            &mut client_writer,
            &Request::Hello {
                v: CLIENT_VERSION,
                key: "alice".to_string(),
            },
        )
        .unwrap();
        let challenge = framing::read_json::<_, Response>(&mut client_reader)
            .unwrap()
            .unwrap();
        assert!(matches!(challenge, Response::Challenge { .. }));

        framing::write_json(
            &mut client_writer,
            &Request::Auth {
                proof: b64_encode(&[0u8; 64]),
            },
        )
        .unwrap();

        let response = framing::read_json::<_, Response>(&mut client_reader)
            .unwrap()
            .unwrap();
        assert!(matches!(
            response,
            Response::Error {
                code: ErrorCode::AuthFailed,
                ..
            }
        ));

        drop(client_writer);
        handle.join().unwrap().unwrap();
        assert_eq!(fs::read_to_string(&app_env).unwrap(), "A=1\n");
    }
}
