//! base64 编解码。协议里的 salt / nonce / 签名都走这里，避免各处重复 import。

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>, CodecError> {
    Ok(STANDARD.decode(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let bytes = [0u8, 1, 2, 250, 255];
        let encoded = b64_encode(&bytes);
        assert_eq!(b64_decode(&encoded).unwrap(), bytes);
    }

    #[test]
    fn rejects_garbage() {
        assert!(b64_decode("not base64!!").is_err());
    }
}
