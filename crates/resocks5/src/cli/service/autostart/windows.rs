//! A `Run` value of the current user in the registry, read by Windows at
//! every logon.

#[cfg(any(windows, test))]
use super::Entry;

/// The longest command line a `Run` value may hold, in UTF-16 units.
#[cfg(windows)]
const LIMIT: usize = 260;

/// One argument, as `CommandLineToArgvW` reads it back.
#[cfg(any(windows, test))]
fn quote(word: &str) -> String {
    if !word.is_empty() && !word.contains([' ', '\t', '"']) {
        return word.to_owned();
    }
    let mut quoted = String::from('"');
    let mut slashes = 0;
    for c in word.chars() {
        if c == '"' {
            // Backslashes before a quote are doubled, the quote is escaped.
            quoted.extend(std::iter::repeat_n('\\', slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        quoted.push(c);
    }
    quoted.extend(std::iter::repeat_n('\\', slashes)); // before the closing quote
    quoted.push('"');
    quoted
}

/// The executable is always quoted: a path cannot hold a quote.
#[cfg(any(windows, test))]
pub(crate) fn command_line(entry: &Entry) -> String {
    let [exe, rest @ ..] = entry.command("start");
    let mut line = format!("\"{exe}\"");
    for word in rest {
        line.push(' ');
        line.push_str(&quote(word));
    }
    line
}

#[cfg(windows)]
pub(crate) use backend::Registry;

#[cfg(windows)]
mod backend {
    use anyhow::{bail, Context, Result};

    use super::super::{Backend, Entry, Registered};
    use super::{command_line, registry, LIMIT};

    const NAME: &str = "resocks5";
    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    /// The switches of the "Startup apps" list.
    const APPROVED: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

    pub(crate) struct Registry {
        /// Keys below `HKEY_CURRENT_USER`.
        pub run: String,
        pub approved: String,
    }

    impl Registry {
        pub fn of_user() -> Self {
            Self {
                run: RUN.to_owned(),
                approved: APPROVED.to_owned(),
            }
        }
    }

    impl Backend for Registry {
        fn location(&self) -> String {
            format!(r"HKCU\{}\{NAME}", self.run)
        }

        fn registered(&self) -> Result<Option<Registered>> {
            let Some(stored) = registry::string(&self.run, NAME).context("read the registry")?
            else {
                return Ok(None);
            };
            // Windows marks an entry switched off with an odd first byte.
            let switch = registry::first_byte(&self.approved, NAME).context("read the registry")?;
            Ok(Some(Registered {
                command: stored.clone(),
                blocked: switch.is_some_and(|byte| byte & 1 == 1),
                stored,
            }))
        }

        fn enable(&self, entry: &Entry) -> Result<()> {
            let line = command_line(entry);
            let length = line.encode_utf16().count();
            if length > LIMIT {
                bail!(
                    "the command takes {length} characters and Windows runs at most {LIMIT}: \
                     use a shorter settings directory (--dir)"
                );
            }
            registry::delete(&self.approved, NAME).context("write the registry")?;
            registry::set_string(&self.run, NAME, &line).context("write the registry")
        }

        fn disable(&self) -> Result<()> {
            registry::delete(&self.run, NAME).context("write the registry")?;
            registry::delete(&self.approved, NAME).context("write the registry")
        }

        fn runs(&self, registered: &Registered, exe: &str) -> bool {
            // Windows paths ignore case.
            let head = format!("\"{exe}\" ").to_lowercase();
            registered.stored.to_lowercase().starts_with(&head)
        }

        fn announce(&self, enabled: bool) -> Vec<String> {
            if enabled {
                vec!["starts at your logon; a console window shows for a moment".to_owned()]
            } else {
                Vec::new()
            }
        }
    }
}

/// The few registry calls used here, on `HKEY_CURRENT_USER`.
#[cfg(windows)]
pub(crate) mod registry {
    use std::ffi::c_void;
    use std::{io, ptr};

    type Hkey = *mut c_void;

    const REG_SZ: u32 = 1;
    const RRF_RT_REG_SZ: u32 = 0x2;
    const RRF_RT_REG_BINARY: u32 = 0x8;
    const NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegSetKeyValueW(
            key: Hkey,
            sub_key: *const u16,
            value: *const u16,
            kind: u32,
            data: *const c_void,
            bytes: u32,
        ) -> i32;
        fn RegGetValueW(
            key: Hkey,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut c_void,
            bytes: *mut u32,
        ) -> i32;
        fn RegDeleteKeyValueW(key: Hkey, sub_key: *const u16, value: *const u16) -> i32;
        #[cfg(test)]
        fn RegDeleteTreeW(key: Hkey, sub_key: *const u16) -> i32;
    }

    /// The predefined handle: `0x8000_0001`, sign-extended.
    fn current_user() -> Hkey {
        0x8000_0001_u32 as i32 as isize as Hkey
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn check(code: i32) -> io::Result<()> {
        match code {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    pub fn set_string(key: &str, name: &str, value: &str) -> io::Result<()> {
        let (key, name, data) = (wide(key), wide(name), wide(value));
        let bytes = u32::try_from(data.len() * 2).map_err(io::Error::other)?;
        // SAFETY: the pointers are NUL-terminated UTF-16 buffers that outlive
        // the call, and `bytes` is the size of `data`.
        check(unsafe {
            RegSetKeyValueW(
                current_user(),
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                bytes,
            )
        })
    }

    /// The value of one of the `flags` types, and its size in bytes.
    fn read(key: &str, name: &str, flags: u32) -> io::Result<Option<(Vec<u16>, usize)>> {
        let (key, name) = (wide(key), wide(name));
        let mut bytes = 0_u32;
        // SAFETY: NUL-terminated names; a null buffer asks for the size only.
        let code = unsafe {
            RegGetValueW(
                current_user(),
                key.as_ptr(),
                name.as_ptr(),
                flags,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut bytes,
            )
        };
        if code == NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        let mut data = vec![0_u16; (bytes as usize).div_ceil(2)];
        // SAFETY: `data` holds at least `bytes` bytes, and the call writes no
        // more than the size it is given; a value grown meanwhile is an error.
        check(unsafe {
            RegGetValueW(
                current_user(),
                key.as_ptr(),
                name.as_ptr(),
                flags,
                ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut bytes,
            )
        })?;
        Ok(Some((data, bytes as usize)))
    }

    pub fn string(key: &str, name: &str) -> io::Result<Option<String>> {
        Ok(read(key, name, RRF_RT_REG_SZ)?.map(|(data, _)| {
            let end = data.iter().position(|unit| *unit == 0);
            String::from_utf16_lossy(&data[..end.unwrap_or(data.len())])
        }))
    }

    pub fn first_byte(key: &str, name: &str) -> io::Result<Option<u8>> {
        Ok(read(key, name, RRF_RT_REG_BINARY)?
            .filter(|(_, bytes)| *bytes > 0)
            .and_then(|(data, _)| data.first().map(|unit| unit.to_le_bytes()[0])))
    }

    /// A missing value or key is not an error.
    pub fn delete(key: &str, name: &str) -> io::Result<()> {
        let (key, name) = (wide(key), wide(name));
        // SAFETY: NUL-terminated names that outlive the call.
        match unsafe { RegDeleteKeyValueW(current_user(), key.as_ptr(), name.as_ptr()) } {
            NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// Removes a key a test made.
    #[cfg(test)]
    pub fn delete_tree(key: &str) -> io::Result<()> {
        let key = wide(key);
        // SAFETY: a NUL-terminated name that outlives the call.
        check(unsafe { RegDeleteTreeW(current_user(), key.as_ptr()) })
    }
}
