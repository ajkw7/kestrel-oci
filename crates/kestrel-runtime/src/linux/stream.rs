//! Pipes and terminals between a client and a process in a container.

use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use super::syscall;
use crate::RuntimeError;

/// How long to wait before failing with `TimedOut`.
const PATIENCE: Duration = Duration::from_millis(250);

/// A pipe takes this much without blocking whenever it can be written to at all.
const PIPE_CHUNK: usize = 4096;
const TERMINAL_CHUNK: usize = 256;

/// One end of a pipe, or the master of a terminal. Reading and writing never block for long, whatever
/// the process on the other side does, but fail with `TimedOut`.
#[derive(Debug)]
pub struct Stream {
    file: File,
    is_terminal: bool,
}

impl Stream {
    pub fn pipe(fd: OwnedFd) -> Self {
        Self {
            file: fd.into(),
            is_terminal: false,
        }
    }

    pub fn terminal(master: OwnedFd) -> Self {
        Self {
            file: master.into(),
            is_terminal: true,
        }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            is_terminal: self.is_terminal,
        })
    }

    pub fn resize(&self, columns: u16, rows: u16) -> Result<(), RuntimeError> {
        syscall::set_terminal_size(self.file.as_raw_fd(), columns, rows)
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let [ready] = syscall::poll_readable([self.file.as_raw_fd()], Some(PATIENCE))
            .map_err(io::Error::other)?;
        if !ready {
            return Err(ErrorKind::TimedOut.into());
        }
        match self.file.read(buf) {
            // How Linux says that no process has the terminal open any more.
            Err(err) if self.is_terminal && err.raw_os_error() == Some(libc::EIO) => Ok(0),
            result => result,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !syscall::poll_writable(self.file.as_raw_fd(), PATIENCE).map_err(io::Error::other)? {
            return Err(ErrorKind::TimedOut.into());
        }
        let most = if self.is_terminal {
            TERMINAL_CHUNK
        } else {
            PIPE_CHUNK
        };
        self.file.write(&buf[..buf.len().min(most)])
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
