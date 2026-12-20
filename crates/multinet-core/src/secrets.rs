//! Owner-only storage for the few secrets MultiNet Local keeps (the proxy password).
//!
//! Files live in `<home>/secrets/` (mode `0700`), are written atomically with mode `0600`,
//! and never appear in logs: [`SecretString`] masks itself in `Debug`/`Display`.
//! On Windows the content is additionally encrypted with DPAPI, which ties it to the current
//! user account.

use std::{
    fs,
    io,
    path::{Path, PathBuf},
};

use crate::config::Config;
use crate::util;

/// A password. Prints only its length; use [`SecretString::reveal`] explicitly.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn reveal(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretString({})", util::mask_secret(&self.0))
    }
}

impl std::fmt::Display for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "***")
    }
}

#[derive(Debug, Clone)]
pub struct SecretStore {
    dir: PathBuf,
}

impl SecretStore {
    /// Use the default secrets directory.
    pub fn open_default() -> io::Result<Self> {
        Self::open(Config::secrets_dir())
    }

    pub fn open(dir: PathBuf) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        #[cfg(unix)]
        {
            // Tighten a directory that pre-dates the mode above.
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&dir)?;
            let mut perm = meta.permissions();
            if perm.mode() & 0o077 != 0 {
                #[allow(clippy::permissions_set_readonly_false)]
                perm.set_mode(0o700);
                fs::set_permissions(&dir, perm)?;
            }
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> io::Result<PathBuf> {
        if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "secret name must be a plain file name"));
        }
        Ok(self.dir.join(name))
    }

    pub fn exists(&self, name: &str) -> bool {
        self.path(name).map(|p| p.exists()).unwrap_or(false)
    }

    pub fn read(&self, name: &str) -> io::Result<Option<SecretString>> {
        let path = self.path(name)?;
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let plain = unprotect(&bytes)?;
        let text = String::from_utf8(plain).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "secret is not UTF-8"))?;
        Ok(Some(SecretString::new(text.trim_end_matches(['\r', '\n']).to_string())))
    }

    pub fn write(&self, name: &str, value: &str) -> io::Result<()> {
        let path = self.path(name)?;
        if value.contains(['\r', '\n']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "secret must be a single line"));
        }
        util::atomic_write(&path, &protect(value.as_bytes())?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = fs::metadata(&path)?.permissions();
            perm.set_mode(0o600);
            fs::set_permissions(&path, perm)?;
        }
        Ok(())
    }

    /// Returns true if a file was removed.
    pub fn delete(&self, name: &str) -> io::Result<bool> {
        let path = self.path(name)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(not(windows))]
fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    // POSIX: confidentiality comes from the 0600 file inside a 0700 directory.
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unprotect(stored: &[u8]) -> io::Result<Vec<u8>> {
    Ok(stored.to_vec())
}

/// Windows: DPAPI ties the ciphertext to the current user account.
#[cfg(windows)]
mod dpapi {
    use super::*;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB},
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    fn take(blob: CRYPT_INTEGER_BLOB) -> io::Result<Vec<u8>> {
        if blob.pbData.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "DPAPI returned no data"));
        }
        // SAFETY: DPAPI returns a buffer of exactly `cbData` bytes owned by the caller, which
        // is released with LocalFree right after the copy.
        let out = unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec() };
        // SAFETY: the pointer came from DPAPI and is freed once.
        unsafe { LocalFree(blob.pbData.cast()) };
        Ok(out)
    }

    pub fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: input blob describes `plain`; output blob is written by DPAPI.
        let ok = unsafe {
            CryptProtectData(&blob(plain), std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        take(out)
    }

    pub fn unprotect(stored: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: input blob describes `stored`; output blob is written by DPAPI.
        let ok = unsafe {
            CryptUnprotectData(&blob(stored), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            return Err(io::Error::other("DPAPI could not decrypt the secret for this Windows account"));
        }
        take(out)
    }
}

#[cfg(windows)]
use dpapi::{protect, unprotect};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_round_trip_and_mask() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::open(dir.path().join("secrets")).unwrap();
        assert!(!store.exists("proxy-password"));
        assert!(store.read("proxy-password").unwrap().is_none());

        store.write("proxy-password", "s3cr3t-پäss").unwrap();
        assert!(store.exists("proxy-password"));
        let got = store.read("proxy-password").unwrap().unwrap();
        assert_eq!(got.reveal(), "s3cr3t-پäss");
        assert!(!format!("{got:?}").contains("s3cr3t"), "Debug must mask");
        assert_eq!(got.to_string(), "***");

        assert!(store.write("proxy-password", "two\nlines").is_err());
        assert!(store.read("../escape").is_err());
        assert!(store.read(".hidden").is_err());
        assert!(store.delete("proxy-password").unwrap());
        assert!(!store.delete("proxy-password").unwrap());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            store.write("f", "x").unwrap();
            let mode = fs::metadata(dir.path().join("secrets/f")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dmode = fs::metadata(dir.path().join("secrets")).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
        }
    }

    #[test]
    fn empty_secret_is_distinct_from_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::open(dir.path().to_path_buf()).unwrap();
        store.write("empty", "").unwrap();
        let got = store.read("empty").unwrap().unwrap();
        assert!(got.is_empty());
    }
}
