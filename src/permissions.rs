use crate::{Result, store};
use std::path::Path;

#[cfg(windows)]
pub(crate) use platform::{current_user_sid, own_new};

/// Checks a user-owned managed resource and restricts access to secret files.
pub(crate) fn managed(path: &Path, directory: bool, secret: bool) -> Result<()> {
    store::check_type(path, directory)?;
    platform::check(
        path,
        Policy::Managed {
            secret,
            #[cfg(windows)]
            allow_admin_owner: false,
        },
    )
}

/// Checks a PowerShell startup file, which Windows may have created with the
/// built-in Administrators group as owner when its creator was elevated.
#[cfg(windows)]
pub(crate) fn powershell_profile(path: &Path) -> Result<()> {
    store::check_type(path, false)?;
    platform::check(
        path,
        Policy::Managed {
            secret: false,
            allow_admin_owner: true,
        },
    )
}

pub(crate) fn parents(path: &Path) -> Result<()> {
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|path| !path.as_os_str().is_empty())
    {
        if store::metadata(parent)?.is_some() {
            store::check_type(parent, true)?;
            platform::check(parent, Policy::Ancestor)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
/// Selects ownership and access rules for a resource or one of its ancestors.
enum Policy {
    Managed {
        secret: bool,
        /// Accept group ownership for an existing Windows PowerShell profile.
        #[cfg(windows)]
        allow_admin_owner: bool,
    },
    Ancestor,
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::{fs, os::unix::fs::MetadataExt};

    pub(super) fn check(path: &Path, policy: Policy) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        let owner = metadata.uid();
        let current = rustix::process::geteuid().as_raw();
        let mode = metadata.mode();
        let valid = match policy {
            Policy::Managed { secret } => {
                let forbidden = if secret { 0o077 } else { 0o022 };
                owner == current
                    && mode & forbidden == 0
                    && (metadata.is_dir() || metadata.nlink() == 1)
            }
            Policy::Ancestor => {
                // A sticky directory such as /tmp protects entries owned by other users.
                (owner == current || owner == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
            }
        };
        if !valid {
            return Err(format!("unsafe ownership or permissions at {}", path.display()).into());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{ffi::c_void, io, mem::size_of, os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW,
                SE_FILE_OBJECT, SetNamedSecurityInfoW,
            },
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, INHERIT_ONLY_ACE,
            IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY,
            TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }

    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    struct UserSid(Vec<usize>);

    impl UserSid {
        fn as_ptr(&self) -> PSID {
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    fn token_user() -> Result<UserSid> {
        let mut token = Token(ptr::null_mut());
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token.0) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut length = 0;
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut length) };
        if length == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut data = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                data.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(UserSid(data))
    }

    pub(crate) fn current_user_sid() -> Result<String> {
        let user = token_user()?;
        let mut text = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user.as_ptr(), &mut text) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let _owned = Descriptor(text.cast());
        // ConvertSidToStringSidW returns a null-terminated UTF-16 string.
        let mut length = 0;
        unsafe {
            while *text.add(length) != 0 {
                length += 1;
            }
            Ok(String::from_utf16(std::slice::from_raw_parts(
                text, length,
            ))?)
        }
    }

    fn trusted(sid: PSID, user: PSID, installer: PSID) -> bool {
        !sid.is_null()
            && unsafe {
                EqualSid(sid, user) != 0
                    || EqualSid(sid, installer) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            }
    }

    // Elevated tokens can default to BUILTIN\Administrators. Only call for
    // resources we just created, never to repair an existing profile.
    pub(crate) fn own_new(path: &Path, directory: bool) -> Result<()> {
        store::check_type(path, directory)?;
        let data = token_user()?;
        let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut descriptor = Descriptor(ptr::null_mut());
        let mut owner = ptr::null_mut();
        let mut status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor.0,
            )
        };
        if status == 0
            && !owner.is_null()
            && unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 }
        {
            status = unsafe {
                SetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    data.as_ptr(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                )
            };
        }
        if status != 0 {
            return Err(format!(
                "could not initialize owner of {}: {}",
                path.display(),
                io::Error::from_raw_os_error(status as i32)
            )
            .into());
        }
        Ok(())
    }

    pub(super) fn check(path: &Path, policy: Policy) -> Result<()> {
        // Windows grants TrustedInstaller ownership of system directories, including C:\.
        let service: Vec<_> = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut installer = Descriptor(ptr::null_mut());
        if unsafe { ConvertStringSidToSidW(service.as_ptr(), &mut installer.0) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let data = token_user()?;
        let user = data.as_ptr();
        let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut descriptor = Descriptor(ptr::null_mut());
        let mut owner = ptr::null_mut();
        let mut acl: *mut ACL = ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut descriptor.0,
            )
        };
        if status != 0 {
            return Err(format!(
                "could not inspect ACL of {}: {}",
                path.display(),
                io::Error::from_raw_os_error(status as i32)
            )
            .into());
        }
        let valid_owner = match policy {
            Policy::Managed {
                allow_admin_owner, ..
            } => {
                !owner.is_null()
                    && unsafe {
                        EqualSid(owner, user) != 0
                            || (allow_admin_owner
                                && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)
                    }
            }
            Policy::Ancestor => trusted(owner, user, installer.0),
        };
        if !valid_owner {
            return Err(format!("unsafe owner at {}", path.display()).into());
        }
        if acl.is_null() {
            return Err(format!("missing DACL at {}", path.display()).into());
        }

        const REPLACE: u32 = GENERIC_WRITE | GENERIC_ALL | 0x000D_0040; // delete, write DAC/owner, delete child
        let forbidden = match policy {
            Policy::Managed { secret, .. } => {
                REPLACE | 0x116 | if secret { GENERIC_READ | 0x1 } else { 0 }
            }
            Policy::Ancestor => REPLACE,
        };
        for index in 0..unsafe { (*acl).AceCount } {
            let mut raw: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(acl, u32::from(index), &mut raw) } == 0 || raw.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || header.AceType == 1 {
                continue;
            }
            if header.AceType == 0 {
                let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
                let sid = (&raw const ace.SidStart).cast_mut().cast();
                if ace.Mask & forbidden == 0 || trusted(sid, user, installer.0) {
                    continue;
                }
            }
            return Err(format!("unsafe or unsupported ACL entry at {}", path.display()).into());
        }
        Ok(())
    }
}
