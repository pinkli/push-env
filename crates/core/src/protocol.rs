//! 请求/响应消息。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::auth::PROTOCOL_VERSION;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// 客户端声明身份并协商版本。
    Hello { v: u8, key: String },
    /// 对 challenge nonce 的签名（base64）。
    Auth { proof: String },
    /// 列出本机所有 target 的元数据（不含值）。
    Targets,
    /// 列出某个 target 的 key 名与值哈希（不含值）。
    Keys { target: String },
    /// 事务式写入。
    Mutate {
        target: String,
        #[serde(default)]
        set: BTreeMap<String, String>,
        #[serde(default)]
        unset: Vec<String>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        expect_rev: Option<u64>,
    },
    /// 服务端生成随机值并写入。
    Generate {
        target: String,
        key: String,
        #[serde(default = "default_bytes")]
        bytes: u32,
        #[serde(default)]
        encoding: Encoding,
        /// 是否把生成的值回传给客户端（还需 target 开启 allow_read）。
        #[serde(default)]
        reveal: bool,
    },
    /// 列出历史快照版本。
    Versions { target: String },
    /// 回滚到某个快照版本。
    Rollback { target: String, version: u64 },
    /// 目标文件状态（doctor 用）。
    Inspect { target: String },
}

fn default_bytes() -> u32 {
    32
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Response {
    Challenge {
        /// base64，长度 16。
        salt: String,
        /// Argon2 内存开销，单位字节（默认 33554432）。
        m: u64,
        t: u32,
        p: u32,
        /// base64，长度 32，一次性。
        nonce: String,
    },
    AuthOk {
        key: String,
    },
    Targets {
        targets: Vec<TargetInfo>,
    },
    Keys {
        target: String,
        keys: Vec<KeyInfo>,
    },
    Mutated {
        target: String,
        path: String,
        rev_before: u64,
        rev_after: u64,
        /// 值发生变化（或新增）的 key。
        changed: Vec<String>,
        /// 被删除的 key。
        removed: Vec<String>,
        /// 因重复定义被清理的行数。
        deduplicated: usize,
        dry_run: bool,
    },
    Generated {
        target: String,
        key: String,
        rev_before: u64,
        rev_after: u64,
        /// 仅当请求 `reveal=true` 且 target 允许读回时返回。
        value: Option<String>,
    },
    Versions {
        target: String,
        versions: Vec<VersionInfo>,
    },
    RolledBack {
        target: String,
        path: String,
        rev_before: u64,
        rev_after: u64,
        /// 被恢复的快照版本。
        version: u64,
    },
    Inspected {
        status: TargetStatus,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    pub id: String,
    pub path: String,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub name: String,
    /// sha256 前 8 位十六进制，用于跨主机比对，不泄漏值。
    pub value_hash8: String,
}

/// 服务端生成的随机值的编码方式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    #[default]
    Base64Url,
    Hex,
    Alnum,
}

impl Encoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Encoding::Base64Url => "base64url",
            Encoding::Hex => "hex",
            Encoding::Alnum => "alnum",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    pub version: u64,
    pub size: u64,
}

/// `doctor` 用的目标文件状态。不包含任何值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetStatus {
    pub target: String,
    pub path: String,
    pub exists: bool,
    pub mode: Option<u32>,
    pub expected_mode: u32,
    pub size: u64,
    pub rev: u64,
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Response::Error {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    VersionMismatch,
    UnknownKey,
    AuthFailed,
    Forbidden,
    Conflict,
    NotFound,
    Io,
    Internal,
}

/// 客户端握手时使用的版本常量，避免各处硬编码。
pub const CLIENT_VERSION: u8 = PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_request(request: &Request) {
        let json = serde_json::to_string(request).unwrap();
        let parsed: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, request);
    }

    fn roundtrip_response(response: &Response) {
        let json = serde_json::to_string(response).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, response);
    }

    #[test]
    fn requests_roundtrip_with_op_tag() {
        let hello = Request::Hello {
            v: 1,
            key: "alice".to_string(),
        };
        roundtrip_request(&hello);
        assert!(serde_json::to_string(&hello)
            .unwrap()
            .contains(r#""op":"hello""#));

        roundtrip_request(&Request::Auth {
            proof: "cHJvb2Y=".to_string(),
        });
        roundtrip_request(&Request::Targets);
        roundtrip_request(&Request::Keys {
            target: "app".to_string(),
        });

        let mut set = BTreeMap::new();
        set.insert("A".to_string(), "1".to_string());
        roundtrip_request(&Request::Mutate {
            target: "app".to_string(),
            set,
            unset: vec!["OLD".to_string()],
            dry_run: true,
            expect_rev: Some(3),
        });
        roundtrip_request(&Request::Generate {
            target: "app".to_string(),
            key: "JWT_SECRET".to_string(),
            bytes: 32,
            encoding: Encoding::Base64Url,
            reveal: false,
        });
        roundtrip_request(&Request::Versions {
            target: "app".to_string(),
        });
        roundtrip_request(&Request::Rollback {
            target: "app".to_string(),
            version: 3,
        });
        roundtrip_request(&Request::Inspect {
            target: "app".to_string(),
        });
    }

    #[test]
    fn generate_fields_default_sensibly() {
        let json = r#"{"op":"generate","target":"app","key":"K"}"#;
        let request: Request = serde_json::from_str(json).unwrap();
        assert_eq!(
            request,
            Request::Generate {
                target: "app".to_string(),
                key: "K".to_string(),
                bytes: 32,
                encoding: Encoding::Base64Url,
                reveal: false,
            }
        );
    }

    #[test]
    fn responses_roundtrip() {
        roundtrip_response(&Response::Challenge {
            salt: "c2FsdA==".to_string(),
            m: 33_554_432,
            t: 3,
            p: 1,
            nonce: "bm9uY2U=".to_string(),
        });
        roundtrip_response(&Response::AuthOk {
            key: "alice".to_string(),
        });
        roundtrip_response(&Response::Targets {
            targets: vec![TargetInfo {
                id: "app".to_string(),
                path: "/srv/app/.env".to_string(),
                format: "dotenv".to_string(),
            }],
        });
        roundtrip_response(&Response::Keys {
            target: "app".to_string(),
            keys: vec![KeyInfo {
                name: "A".to_string(),
                value_hash8: "6b86b273".to_string(),
            }],
        });
        roundtrip_response(&Response::Mutated {
            target: "app".to_string(),
            path: "/srv/app/.env".to_string(),
            rev_before: 1,
            rev_after: 2,
            changed: vec!["A".to_string()],
            removed: Vec::new(),
            deduplicated: 0,
            dry_run: false,
        });
        roundtrip_response(&Response::Generated {
            target: "app".to_string(),
            key: "JWT_SECRET".to_string(),
            rev_before: 2,
            rev_after: 3,
            value: None,
        });
        roundtrip_response(&Response::Versions {
            target: "app".to_string(),
            versions: vec![VersionInfo {
                version: 3,
                size: 42,
            }],
        });
        roundtrip_response(&Response::RolledBack {
            target: "app".to_string(),
            path: "/srv/app/.env".to_string(),
            rev_before: 4,
            rev_after: 5,
            version: 3,
        });
        roundtrip_response(&Response::Inspected {
            status: TargetStatus {
                target: "app".to_string(),
                path: "/srv/app/.env".to_string(),
                exists: true,
                mode: Some(0o640),
                expected_mode: 0o640,
                size: 42,
                rev: 3,
            },
        });
        roundtrip_response(&Response::error(ErrorCode::AuthFailed, "bad proof"));
    }

    #[test]
    fn error_codes_are_snake_case() {
        let json =
            serde_json::to_string(&Response::error(ErrorCode::VersionMismatch, "v2")).unwrap();
        assert!(json.contains(r#""code":"version_mismatch""#));
    }
}
