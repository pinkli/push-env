//! 从 `/dev/tty` 读取口令，关闭回显。
//!
//! 必须直连 tty：协议占用了 stdin/stdout，`--stdin` 也会占用标准输入，
//! 口令不能从管道读。

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};

use rustix::termios::{LocalModes, OptionalActions};
use zeroize::{Zeroize, Zeroizing};

pub fn read_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;

    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let original = rustix::termios::tcgetattr(&tty).map_err(errno_to_io)?;
    let mut hidden = original.clone();
    hidden.local_modes.remove(LocalModes::ECHO);
    hidden.local_modes.remove(LocalModes::ECHONL);
    rustix::termios::tcsetattr(&tty, OptionalActions::Now, &hidden).map_err(errno_to_io)?;

    let guard = EchoGuard {
        tty: &tty,
        original,
    };

    let mut buffer = String::new();
    {
        let mut reader = BufReader::new(&tty);
        reader.read_line(&mut buffer)?;
    }
    drop(guard);

    tty.write_all(b"\n")?;
    tty.flush()?;

    let trimmed = buffer.trim_end_matches(['\r', '\n']).to_string();
    buffer.zeroize();
    Ok(Zeroizing::new(trimmed))
}

fn errno_to_io(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

/// 普通（非隐藏）的 tty 输入，用于确认类提示。
pub fn read_line(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let mut buffer = String::new();
    BufReader::new(&tty).read_line(&mut buffer)?;
    Ok(buffer.trim().to_string())
}

struct EchoGuard<'a> {
    tty: &'a File,
    original: rustix::termios::Termios,
}

impl Drop for EchoGuard<'_> {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(self.tty, OptionalActions::Now, &self.original);
    }
}
