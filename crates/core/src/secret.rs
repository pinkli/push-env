//! 随机值生成。服务端与 CLI（`gen --group` 本地生成）共用同一套编码规则。

use crate::codec::b64_url_encode;
use crate::protocol::Encoding;

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("length must be between 1 and 4096 bytes")]
    Length,
    #[error("random source failed: {0}")]
    Random(String),
}

pub fn generate(bytes: u32, encoding: Encoding) -> Result<String, SecretError> {
    if bytes == 0 || bytes > 4096 {
        return Err(SecretError::Length);
    }

    let mut raw = vec![0u8; bytes as usize];
    getrandom::fill(&mut raw).map_err(|error| SecretError::Random(error.to_string()))?;

    Ok(match encoding {
        Encoding::Base64Url => b64_url_encode(&raw),
        Encoding::Hex => raw.iter().map(|byte| format!("{byte:02x}")).collect(),
        Encoding::Alnum => alnum(&raw),
    })
}

/// 拒绝采样去掉 248..=255，避免取模偏置；输出长度约等于 `bytes`。
fn alnum(entropy: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    entropy
        .iter()
        .filter(|byte| **byte < 248)
        .map(|byte| ALPHABET[(byte % 62) as usize] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_length_matches_input_bytes() {
        let value = generate(32, Encoding::Base64Url).unwrap();
        assert_eq!(value.len(), 43);
        assert!(value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn hex_is_twice_as_long() {
        let value = generate(16, Encoding::Hex).unwrap();
        assert_eq!(value.len(), 32);
        assert!(value.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn alnum_is_approximately_the_requested_length() {
        let value = generate(64, Encoding::Alnum).unwrap();
        assert!((60..=64).contains(&value.len()));
        assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn values_differ_between_calls() {
        let a = generate(32, Encoding::Base64Url).unwrap();
        let b = generate(32, Encoding::Base64Url).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_out_of_range_lengths() {
        assert!(generate(0, Encoding::Base64Url).is_err());
        assert!(generate(4097, Encoding::Base64Url).is_err());
    }
}
