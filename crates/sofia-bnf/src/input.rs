//! Shared input conversion helpers.

/// Input accepted by the byte-oriented grammar functions.
///
/// This trait is implemented for common string and byte-slice types. `Option`
/// inputs are also accepted so ports of upstream C tests can represent a null
/// pointer as `None`; `None` is treated like upstream C treats `NULL`.
pub trait BnfInput {
    /// Returns the input as bytes, or `None` for a null-like input.
    fn as_bnf_bytes(&self) -> Option<&[u8]>;
}

impl BnfInput for str {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        Some(self.as_bytes())
    }
}

impl BnfInput for String {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        Some(self.as_bytes())
    }
}

impl BnfInput for [u8] {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        Some(self)
    }
}

impl<const N: usize> BnfInput for [u8; N] {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        Some(&self[..])
    }
}

impl BnfInput for Vec<u8> {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        Some(self)
    }
}

impl<T: BnfInput + ?Sized> BnfInput for &T {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        (**self).as_bnf_bytes()
    }
}

impl<T: BnfInput> BnfInput for Option<T> {
    #[inline]
    fn as_bnf_bytes(&self) -> Option<&[u8]> {
        self.as_ref().and_then(BnfInput::as_bnf_bytes)
    }
}

/// Maps a logical C-string input without exposing a lifetime tied to the
/// input wrapper itself. `None` inputs produce the callback type's default.
pub(crate) fn map_bnf_input<R: Default>(input: impl BnfInput, f: impl FnOnce(&[u8]) -> R) -> R {
    match input.as_bnf_bytes() {
        Some(bytes) => f(c_prefix(bytes)),
        None => R::default(),
    }
}

/// Returns the C-string prefix of a byte slice.
///
/// Upstream APIs accept NUL-terminated strings. Rust slices already carry a
/// length, but treating an embedded NUL as the end preserves the observable
/// upstream behavior for C-string input.
pub(crate) fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

#[inline]
pub(crate) fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}
