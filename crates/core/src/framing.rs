//! stdio 线协议的分帧。
//!
//! 传输是 SSH 的 stdin/stdout，因此必须处理两类现实问题：
//!
//! 1. **MOTD / shell rc 污染 stdout**：先写一段魔数，客户端在读取前丢弃噪声，
//!    最多搜索 [`MAX_MAGIC_SCAN`] 字节。
//! 2. **粘包/半包**：使用 `u32 BE 长度 + JSON` 的定长帧，单帧上限 [`MAX_FRAME`]。
//!
//! 所有写操作都会 flush，保证请求-响应式交互不会死锁。

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;

/// 连接开始时服务端写出的魔数。
pub const MAGIC: &[u8] = b"\x00PUSHENV/1\n";

/// 单帧上限 8 MiB（env 文件远小于此）。
pub const MAX_FRAME: usize = 8 * 1024 * 1024;

/// 客户端为寻找魔数最多丢弃的字节数。
pub const MAX_MAGIC_SCAN: usize = 8 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("frame too large: {0} bytes")]
    TooLarge(usize),
    #[error("magic header not found in the first {MAX_MAGIC_SCAN} bytes")]
    MagicNotFound,
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("invalid json payload: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn write_magic<W: Write>(writer: &mut W) -> Result<(), FrameError> {
    writer.write_all(MAGIC)?;
    writer.flush()?;
    Ok(())
}

/// 从字节流中搜索魔数，丢弃它之前的所有内容（登录横幅、shell 提示等）。
pub fn read_magic<R: Read>(reader: &mut R) -> Result<(), FrameError> {
    let mut matched = 0usize;
    let mut scanned = 0usize;
    let mut byte = [0u8; 1];

    while scanned < MAX_MAGIC_SCAN {
        match reader.read(&mut byte) {
            Ok(0) => return Err(FrameError::MagicNotFound),
            Ok(_) => {
                scanned += 1;
                if byte[0] == MAGIC[matched] {
                    matched += 1;
                    if matched == MAGIC.len() {
                        return Ok(());
                    }
                } else {
                    // 魔数以 0x00 开头，失配时只需考虑是否重新从首字节开始。
                    matched = usize::from(byte[0] == MAGIC[0]);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FrameError::Io(error)),
        }
    }

    Err(FrameError::MagicNotFound)
}

pub fn write_json<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), FrameError> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let length = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;

    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// 读取一帧。干净的对端关闭（帧边界处 EOF）返回 `Ok(None)`。
pub fn read_json<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;

    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::UnexpectedEof),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FrameError::Io(error)),
        }
    }

    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge(length));
    }

    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::protocol::{Request, Response};

    use super::*;

    #[test]
    fn json_frame_roundtrip_and_clean_eof() {
        let request = Request::Hello {
            v: 1,
            key: "alice".to_string(),
        };
        let mut buffer = Vec::new();
        write_json(&mut buffer, &request).unwrap();
        write_json(
            &mut buffer,
            &Request::Auth {
                proof: "abc".to_string(),
            },
        )
        .unwrap();

        let mut cursor = Cursor::new(buffer);
        assert_eq!(read_json::<_, Request>(&mut cursor).unwrap(), Some(request));
        assert_eq!(
            read_json::<_, Request>(&mut cursor).unwrap(),
            Some(Request::Auth {
                proof: "abc".to_string()
            })
        );
        assert_eq!(read_json::<_, Request>(&mut cursor).unwrap(), None);
    }

    #[test]
    fn magic_is_found_after_banner_noise() {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(b"Welcome to web1\r\nLast login: ...\r\n");
        buffer.extend_from_slice(b"bash: cannot set terminal process group\r\n");
        write_magic(&mut buffer).unwrap();
        write_json(
            &mut buffer,
            &Response::AuthOk {
                key: "alice".into(),
            },
        )
        .unwrap();

        let mut cursor = Cursor::new(buffer);
        read_magic(&mut cursor).unwrap();
        assert_eq!(
            read_json::<_, Response>(&mut cursor).unwrap(),
            Some(Response::AuthOk {
                key: "alice".to_string()
            })
        );
    }

    #[test]
    fn missing_magic_is_reported() {
        let mut cursor = Cursor::new(b"just a banner, no protocol here".to_vec());
        assert!(matches!(
            read_magic(&mut cursor),
            Err(FrameError::MagicNotFound)
        ));
    }

    #[test]
    fn truncated_header_is_rejected() {
        let mut cursor = Cursor::new(vec![0u8, 0u8]);
        assert!(matches!(
            read_json::<_, Request>(&mut cursor),
            Err(FrameError::UnexpectedEof)
        ));
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let declared = (MAX_FRAME as u32) + 1;
        let mut cursor = Cursor::new(declared.to_be_bytes().to_vec());
        assert!(matches!(
            read_json::<_, Request>(&mut cursor),
            Err(FrameError::TooLarge(_))
        ));
    }

    #[test]
    fn invalid_json_is_rejected() {
        let mut buffer = Vec::new();
        let body = b"{not json}";
        buffer.extend_from_slice(&(body.len() as u32).to_be_bytes());
        buffer.extend_from_slice(body);
        assert!(matches!(
            read_json::<_, Request>(&mut Cursor::new(buffer)),
            Err(FrameError::Json(_))
        ));
    }
}
