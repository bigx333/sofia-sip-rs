//! MD5 digest support.
//!
//! The implementation uses the audited `RustCrypto` `md-5` crate while
//! retaining the streaming and string/NUL conveniences provided by upstream
//! `su_md5.c`.  In particular, the `str0` helpers append the C string
//! terminator to the digest input, and the `stri` helpers fold ASCII upper
//! case to lower case before hashing.

use md5::{Digest, Md5};

fn c_bytes(value: &str) -> &[u8] {
    let bytes = value.as_bytes();
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

/// Streaming MD5 digest state.
///
/// Unlike the upstream fixed-buffer API, finalizing is non-destructive:
/// [`SuMd5::digest`] and [`SuMd5::hexdigest`] clone the internal state, so
/// callers may continue updating the same object afterwards if needed.
#[derive(Clone, Debug, Default)]
pub struct SuMd5 {
    inner: Md5,
}

impl SuMd5 {
    /// Creates an empty digest state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hashes raw bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Hashes raw bytes after ASCII lower-casing, corresponding to
    /// upstream `su_md5_iupdate()`.
    pub fn update_i(&mut self, data: &[u8]) {
        let lower: Vec<u8> = data.iter().map(|byte| byte.to_ascii_lowercase()).collect();
        self.update(&lower);
    }

    /// Hashes the bytes of a C-style string, stopping before its first NUL.
    /// A missing string contributes no bytes, matching upstream's treatment
    /// of a NULL input to `su_md5_strupdate()`.
    pub fn update_str(&mut self, data: Option<&str>) {
        if let Some(data) = data {
            self.update(c_bytes(data));
        }
    }

    /// Hashes the bytes of a C-style string including its NUL terminator.
    ///
    /// `None` represents a C NULL pointer and contributes exactly one NUL
    /// byte, as upstream `su_md5_str0update()` does.
    pub fn update_str0(&mut self, data: Option<&str>) {
        if let Some(data) = data {
            self.update(c_bytes(data));
        }
        self.update(&[0]);
    }

    /// Hashes a string after ASCII lower-casing, excluding a terminator.
    pub fn update_stri(&mut self, data: Option<&str>) {
        if let Some(data) = data {
            self.update_i(c_bytes(data));
        }
    }

    /// Hashes a string after ASCII lower-casing and appends its C NUL
    /// terminator.  `None` contributes exactly one NUL byte.
    pub fn update_stri0(&mut self, data: Option<&str>) {
        if let Some(data) = data {
            self.update_i(c_bytes(data));
        }
        self.update(&[0]);
    }

    /// Upstream-named alias for [`SuMd5::update`].
    pub fn update_bytes(&mut self, data: &[u8]) {
        self.update(data);
    }

    /// Returns the current 128-bit digest.
    pub fn digest(&self) -> [u8; 16] {
        self.inner.clone().finalize().into()
    }

    /// Returns the current digest as lowercase hexadecimal text.
    pub fn hexdigest(&self) -> String {
        hex::encode(self.digest())
    }
}

/// Calculates the MD5 digest of `data`.
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut digest = SuMd5::new();
    digest.update(data);
    digest.digest()
}

/// Calculates the MD5 digest of `data` and returns lowercase hexadecimal.
pub fn md5_hex(data: &[u8]) -> String {
    hex::encode(md5_bytes(data))
}
