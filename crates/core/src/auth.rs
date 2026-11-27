//! 口令派生与挑战签名。
//!
//! 设计要点（对应 PLAN.md 第 4 节）：
//!
//! - 口令从**不**发送到服务端，服务端也**不**保存任何可比较的秘密；
//! - 客户端用 `Argon2id(passphrase, salt)` 派生 32 字节 seed，确定性地得到一把
//!   Ed25519 密钥；服务端只保存 `salt + 参数 + 公钥`；
//! - 认证 = 对「协议版本 + key 名 + 一次性 nonce」签名，服务端验签；
//! - 因此 `server.toml` 泄漏只能验证签名，无法冒充写入。
//!
//! 口令字符串本身无法被本模块清零（`&str` 不可变），调用方应使用
//! [`zeroize::Zeroizing`] 持有它。

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signature, Signer, Verifier};
use zeroize::Zeroize;

pub use ed25519_dalek::{SigningKey, VerifyingKey};

/// 协议版本，参与签名上下文，防止跨版本重放。
pub const PROTOCOL_VERSION: u8 = 1;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
pub const PROOF_LEN: usize = 64;

const SIGNING_CONTEXT: &[u8] = b"push-env/v1|";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid Argon2 parameters: {0}")]
    Kdf(String),
    #[error("key derivation failed: {0}")]
    Derive(String),
    #[error("random source failed: {0}")]
    Random(String),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid public key")]
    InvalidPublicKey,
}

/// Argon2id 参数。内存以 KiB 计；线上/配置里用字节表示（见 [`Self::mem_bytes`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub time: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// 32 MiB / t=3 / p=1（已确认的默认值）。
    pub const DEFAULT: Self = Self {
        mem_kib: 32 * 1024,
        time: 3,
        parallelism: 1,
    };

    pub fn validate(self) -> Result<Self, AuthError> {
        argon2_params(self)?;
        Ok(self)
    }

    pub const fn mem_bytes(self) -> u64 {
        self.mem_kib as u64 * 1024
    }

    /// 从协议/配置里的「字节数」还原参数。
    pub fn from_wire(mem_bytes: u64, time: u32, parallelism: u32) -> Result<Self, AuthError> {
        if mem_bytes == 0 || mem_bytes % 1024 != 0 {
            return Err(AuthError::Kdf(format!(
                "memory cost must be a positive multiple of 1024 bytes, got {mem_bytes}"
            )));
        }
        let mem_kib = u32::try_from(mem_bytes / 1024)
            .map_err(|_| AuthError::Kdf("memory cost is too large".to_string()))?;
        Self {
            mem_kib,
            time,
            parallelism,
        }
        .validate()
    }
}

fn argon2_params(params: KdfParams) -> Result<Params, AuthError> {
    Params::new(
        params.mem_kib,
        params.time,
        params.parallelism,
        Some(SEED_LEN),
    )
    .map_err(|error| AuthError::Kdf(error.to_string()))
}

/// 一次密钥登记的结果：全部公开信息，可安全放进 `server.toml`。
#[derive(Debug, Clone)]
pub struct KeyRegistration {
    pub salt: [u8; SALT_LEN],
    pub params: KdfParams,
    pub verifying_key: VerifyingKey,
}

/// 生成 16 字节随机 salt。
pub fn generate_salt() -> Result<[u8; SALT_LEN], AuthError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|error| AuthError::Random(error.to_string()))?;
    Ok(salt)
}

/// 生成随机 salt，并由口令派生公钥。私钥只在内存中存在，函数返回时即被清零。
pub fn register_key(passphrase: &str, params: KdfParams) -> Result<KeyRegistration, AuthError> {
    let params = params.validate()?;
    let salt = generate_salt()?;
    let signing = derive_signing_key(passphrase, &salt, params)?;
    Ok(KeyRegistration {
        salt,
        params,
        verifying_key: signing.verifying_key(),
    })
}

/// 确定性派生：同一口令 + 同一 salt + 同一参数 → 同一把密钥。
pub fn derive_signing_key(
    passphrase: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<SigningKey, AuthError> {
    if salt.is_empty() {
        return Err(AuthError::Kdf("salt must not be empty".to_string()));
    }
    let params = params.validate()?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params(params)?);

    let mut seed = [0u8; SEED_LEN];
    if let Err(error) = argon.hash_password_into(passphrase.as_bytes(), salt, &mut seed) {
        seed.zeroize();
        return Err(AuthError::Derive(error.to_string()));
    }

    let signing = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(signing)
}

/// 一次连接使用一次，验签后作废。
pub fn generate_nonce() -> Result<[u8; NONCE_LEN], AuthError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|error| AuthError::Random(error.to_string()))?;
    Ok(nonce)
}

/// 被签名的消息：`push-env/v1|<key_id>|<nonce>`。
pub fn proof_message(key_id: &str, nonce: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_CONTEXT.len() + key_id.len() + 1 + nonce.len());
    message.extend_from_slice(SIGNING_CONTEXT);
    message.extend_from_slice(key_id.as_bytes());
    message.push(b'|');
    message.extend_from_slice(nonce);
    message
}

pub fn sign_proof(signing: &SigningKey, key_id: &str, nonce: &[u8]) -> [u8; PROOF_LEN] {
    signing.sign(&proof_message(key_id, nonce)).to_bytes()
}

pub fn verify_proof(
    verifying: &VerifyingKey,
    key_id: &str,
    nonce: &[u8],
    proof: &[u8],
) -> Result<(), AuthError> {
    let bytes: &[u8; PROOF_LEN] = proof.try_into().map_err(|_| AuthError::InvalidSignature)?;
    let signature = Signature::from_bytes(bytes);
    verifying
        .verify(&proof_message(key_id, nonce), &signature)
        .map_err(|_| AuthError::InvalidSignature)
}

pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey, AuthError> {
    let bytes: &[u8; 32] = bytes.try_into().map_err(|_| AuthError::InvalidPublicKey)?;
    VerifyingKey::from_bytes(bytes).map_err(|_| AuthError::InvalidPublicKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用低开销参数，避免每次都真的跑 32 MiB。
    fn fast() -> KdfParams {
        KdfParams {
            mem_kib: 8,
            time: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn derivation_is_deterministic() {
        let salt = [7u8; SALT_LEN];
        let a = derive_signing_key("correct horse battery staple", &salt, fast()).unwrap();
        let b = derive_signing_key("correct horse battery staple", &salt, fast()).unwrap();
        assert_eq!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn different_passphrase_gives_different_key() {
        let salt = [7u8; SALT_LEN];
        let a = derive_signing_key("one", &salt, fast()).unwrap();
        let b = derive_signing_key("two", &salt, fast()).unwrap();
        assert_ne!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn different_salt_gives_different_key() {
        let a = derive_signing_key("same", &[1u8; SALT_LEN], fast()).unwrap();
        let b = derive_signing_key("same", &[2u8; SALT_LEN], fast()).unwrap();
        assert_ne!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let registration = register_key("passphrase", fast()).unwrap();
        let signing =
            derive_signing_key("passphrase", &registration.salt, registration.params).unwrap();
        let nonce = generate_nonce().unwrap();
        let proof = sign_proof(&signing, "alice", &nonce);

        assert!(verify_proof(&registration.verifying_key, "alice", &nonce, &proof).is_ok());
    }

    #[test]
    fn proof_is_bound_to_key_id_and_nonce() {
        let registration = register_key("passphrase", fast()).unwrap();
        let signing =
            derive_signing_key("passphrase", &registration.salt, registration.params).unwrap();
        let nonce = generate_nonce().unwrap();
        let proof = sign_proof(&signing, "alice", &nonce);

        assert!(verify_proof(&registration.verifying_key, "bob", &nonce, &proof).is_err());

        let mut other_nonce = nonce;
        other_nonce[0] ^= 0xff;
        assert!(verify_proof(&registration.verifying_key, "alice", &other_nonce, &proof).is_err());
    }

    #[test]
    fn rejects_malformed_proofs() {
        let registration = register_key("passphrase", fast()).unwrap();
        let nonce = [0u8; NONCE_LEN];

        assert!(verify_proof(&registration.verifying_key, "alice", &nonce, &[0u8; 63]).is_err());
        assert!(verify_proof(&registration.verifying_key, "alice", &nonce, &[0u8; 64]).is_err());
    }

    #[test]
    fn public_key_roundtrip() {
        let registration = register_key("passphrase", fast()).unwrap();
        let bytes = registration.verifying_key.to_bytes();
        let parsed = verifying_key_from_bytes(&bytes).unwrap();
        assert_eq!(parsed, registration.verifying_key);

        assert!(verifying_key_from_bytes(&[0u8; 31]).is_err());
    }

    #[test]
    fn default_params_are_32_mib() {
        assert_eq!(KdfParams::DEFAULT.mem_bytes(), 33_554_432);
        assert_eq!(KdfParams::DEFAULT.mem_kib, 32 * 1024);
        assert_eq!(KdfParams::DEFAULT.time, 3);
        assert_eq!(KdfParams::DEFAULT.parallelism, 1);
    }

    #[test]
    fn wire_params_roundtrip() {
        let params = KdfParams::DEFAULT;
        let restored =
            KdfParams::from_wire(params.mem_bytes(), params.time, params.parallelism).unwrap();
        assert_eq!(restored, params);
    }

    #[test]
    fn rejects_invalid_params() {
        assert!(KdfParams::from_wire(0, 3, 1).is_err());
        assert!(KdfParams::from_wire(1000, 3, 1).is_err());
        assert!(KdfParams {
            mem_kib: 0,
            time: 3,
            parallelism: 1
        }
        .validate()
        .is_err());
    }

    #[test]
    fn rejects_empty_salt() {
        assert!(derive_signing_key("passphrase", &[], fast()).is_err());
    }
}
