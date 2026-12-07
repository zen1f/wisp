use std::fmt;

#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, anyhow};

/// Authorized local OS principal permitted to connect to the control plane
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerPrincipal {
    #[cfg(unix)]
    uid: u32,
    #[cfg(windows)]
    sid: String,
}

impl OwnerPrincipal {
    /// Resolves the OS principal of the current process
    pub fn current() -> Result<Self> {
        #[cfg(unix)]
        {
            // SAFETY: `getuid` takes no arguments and is always safe to call
            let uid = unsafe { libc::getuid() };
            Ok(Self { uid })
        }

        #[cfg(windows)]
        {
            let sid = current_windows_user_sid()?;
            Self::parse(&sid)
        }
    }

    /// Parses a platform owner identifier (`uid` on Unix, SID string on Windows)
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("owner principal cannot be empty"));
        }

        #[cfg(unix)]
        {
            let uid = trimmed.parse::<u32>().with_context(|| format!("invalid unix owner uid: {trimmed}"))?;
            Ok(Self { uid })
        }

        #[cfg(windows)]
        {
            if !is_valid_sid_syntax(trimmed) {
                return Err(anyhow!("invalid windows owner SID: {trimmed}"));
            }
            Ok(Self { sid: trimmed.to_string() })
        }
    }

    /// Formats the owner principal for passing via `--owner`
    pub fn as_cli_arg(&self) -> String {
        #[cfg(unix)]
        {
            self.uid.to_string()
        }

        #[cfg(windows)]
        {
            self.sid.clone()
        }
    }

    #[cfg(all(unix, any(feature = "server", test)))]
    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    #[cfg(all(unix, any(feature = "server", test)))]
    pub(crate) fn is_uid_authorized(peer_uid: u32, allowed: Option<&Self>) -> bool {
        peer_uid == 0 || allowed.is_some_and(|owner| peer_uid == owner.uid)
    }

    #[cfg(all(windows, any(feature = "server", test)))]
    pub(crate) fn sid(&self) -> &str {
        &self.sid
    }
}

impl fmt::Display for OwnerPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        {
            write!(f, "{}", self.uid)
        }

        #[cfg(windows)]
        {
            f.write_str(&self.sid)
        }
    }
}

#[cfg(windows)]
fn is_valid_sid_syntax(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };

    !rest.is_empty() && rest.split('-').all(|segment| !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(windows)]
fn current_windows_user_sid() -> Result<String> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = ptr::null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(anyhow!("OpenProcessToken failed with code {}", unsafe { GetLastError() }));
    }

    let result = (|| {
        let mut needed: u32 = 0;
        let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
        let err = unsafe { GetLastError() };
        if needed == 0 || err != ERROR_INSUFFICIENT_BUFFER {
            return Err(anyhow!("GetTokenInformation size query failed with code {err}"));
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed) };
        if ok == 0 {
            return Err(anyhow!("GetTokenInformation failed with code {}", unsafe { GetLastError() }));
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_wide: *mut u16 = ptr::null_mut();
        let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
        if converted == 0 || sid_wide.is_null() {
            return Err(anyhow!("ConvertSidToStringSidW failed with code {}", unsafe { GetLastError() }));
        }

        let sid = unsafe {
            let mut len = 0usize;
            while *sid_wide.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_wide, len);
            let text = String::from_utf16_lossy(slice);
            LocalFree(sid_wide.cast());
            text
        };
        Ok(sid)
    })();

    unsafe {
        CloseHandle(token);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_unix_owner_parse_and_authorization() {
        let owner = OwnerPrincipal::parse("501").unwrap();
        assert_eq!(owner.uid(), 501);
        assert_eq!(owner.as_cli_arg(), "501");

        assert!(OwnerPrincipal::is_uid_authorized(0, None));
        assert!(!OwnerPrincipal::is_uid_authorized(501, None));
        assert!(OwnerPrincipal::is_uid_authorized(0, Some(&owner)));
        assert!(OwnerPrincipal::is_uid_authorized(501, Some(&owner)));
        assert!(!OwnerPrincipal::is_uid_authorized(502, Some(&owner)));

        assert!(OwnerPrincipal::parse("").is_err());
        assert!(OwnerPrincipal::parse("abc").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_owner_parse() {
        let owner = OwnerPrincipal::parse("S-1-5-21-100-200-300-1001").unwrap();
        assert_eq!(owner.sid(), "S-1-5-21-100-200-300-1001");
        assert!(OwnerPrincipal::parse("").is_err());
        assert!(OwnerPrincipal::parse("S-1-").is_err());
        assert!(OwnerPrincipal::parse("not-a-sid").is_err());
    }
}
