use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
#[cfg(feature = "server")]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GetLastError};
use windows_sys::Win32::Storage::FileSystem::WaitNamedPipeW;

use crate::client;
#[cfg(feature = "server")]
use crate::owner::OwnerPrincipal;
#[cfg(feature = "server")]
use crate::server;

const PIPE_NAME: &str = r"\\.\pipe\wisp-helper";

pub(crate) struct PipeClientTransport {
    pipe_name: &'static str,
}

#[cfg(feature = "server")]
pub(crate) struct PipeServerTransport {
    sddl: String,
    pipe_name: &'static str,
    current: NamedPipeServer,
}

impl PipeClientTransport {
    pub(crate) fn default_pipe() -> Self {
        Self { pipe_name: PIPE_NAME }
    }
}

impl client::Transport for PipeClientTransport {
    fn is_available(&self) -> bool {
        let wide = encode_wide(self.pipe_name);
        // SAFETY: `wide` is NUL-terminated UTF-16
        let ready = unsafe { WaitNamedPipeW(wide.as_ptr(), 0) };
        if ready != 0 {
            return true;
        }
        let err = unsafe { GetLastError() };
        err == ERROR_SEM_TIMEOUT || err == ERROR_PIPE_BUSY
    }

    fn send(&self, request: &str, timeout: Duration) -> Result<String> {
        let wide = encode_wide(self.pipe_name);
        let deadline = Instant::now() + timeout;

        let mut pipe = loop {
            match OpenOptions::new().read(true).write(true).open(self.pipe_name) {
                Ok(file) => break file,
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(anyhow!("timed out waiting for helper named pipe"));
                    }
                    let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
                    // SAFETY: `wide` is NUL-terminated UTF-16
                    let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) };
                    if waited == 0 {
                        return Err(anyhow!("WaitNamedPipeW failed with code {}", unsafe { GetLastError() }));
                    }
                }
                Err(err) => return Err(err).context("failed to connect to helper named pipe"),
            }
        };

        pipe.write_all(format!("{request}\n").as_bytes()).context("failed to write control request")?;
        pipe.flush().context("failed to flush control request")?;

        let mut line = String::new();
        BufReader::new(pipe).read_line(&mut line).context("failed to read control response")?;
        Ok(line)
    }
}

#[cfg(feature = "server")]
impl PipeServerTransport {
    pub(crate) fn bind(allowed_owner: Option<&OwnerPrincipal>) -> Result<Self> {
        let sddl = build_sddl(allowed_owner);
        let current = create_pipe_instance(PIPE_NAME, &sddl, true)?;
        Ok(Self {
            sddl,
            current,
            pipe_name: PIPE_NAME,
        })
    }
}

#[cfg(feature = "server")]
impl server::Transport for PipeServerTransport {
    type Stream = NamedPipeServer;

    fn addr(&self) -> &str {
        self.pipe_name
    }

    async fn accept(&mut self) -> Result<Self::Stream> {
        self.current.connect().await.context("failed to accept named pipe control connection")?;
        let next = create_pipe_instance(self.pipe_name, &self.sddl, false)?;
        Ok(std::mem::replace(&mut self.current, next))
    }
}

fn encode_wide(input: &str) -> Vec<u16> {
    input.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(feature = "server")]
fn build_sddl(allowed_owner: Option<&OwnerPrincipal>) -> String {
    match allowed_owner {
        Some(owner) => format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})", owner.sid()),
        None => String::from("D:(A;;GA;;;SY)(A;;GA;;;BA)"),
    }
}

#[cfg(feature = "server")]
fn create_pipe_instance(pipe_name: &str, sddl: &str, first_instance: bool) -> Result<NamedPipeServer> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{LocalFree, PSECURITY_DESCRIPTOR};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    const SDDL_REVISION_1: u32 = 1;

    let wide_sddl = encode_wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let converted = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide_sddl.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut()) };
    if converted == 0 || sd.is_null() {
        return Err(anyhow!("failed to build pipe security descriptor, code={}", unsafe { GetLastError() }));
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let created = unsafe {
        ServerOptions::new().first_pipe_instance(first_instance).create_with_security_attributes_raw(pipe_name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
    };

    unsafe {
        LocalFree(sd.cast());
    }

    created.with_context(|| format!("failed to create named pipe server at {pipe_name}"))
}
