//! push-env 共享核心。
//!
//! - [`envfile`]：`.env` 文件的解析、渲染与增量修改（CLI 与服务端共用，
//!   保证「预览结果」和「最终落盘结果」完全一致）。
//! - [`auth`]：口令派生（Argon2id）与挑战签名（Ed25519）。
//! - [`codec`]：base64 编解码。
//! - [`framing`]：SSH stdio 上的魔数 + 长度前缀 JSON 帧。
//! - [`protocol`]：请求/响应消息。

#![forbid(unsafe_code)]

pub mod auth;
pub mod codec;
pub mod config;
pub mod envfile;
pub mod framing;
pub mod protocol;
pub mod secret;
