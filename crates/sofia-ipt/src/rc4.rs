//! RC4 stream cipher compatible with Sofia SIP's `rc4.c`.
//!
//! RC4 is not suitable for new cryptographic designs. This implementation is
//! provided for protocol compatibility with the Sofia SIP codebase.

use crate::IptError;

/// RC4 cipher state.
///
/// The state is advanced by [`Rc4::apply_keystream`], so repeated calls
/// continue the same keystream rather than restarting it.
#[derive(Clone)]
pub struct Rc4 {
    i: u8,
    j: u8,
    array: [u8; 256],
}

impl Rc4 {
    /// Initializes RC4 state from a non-empty key.
    ///
    /// # Panics
    ///
    /// Panics if `key` is empty. Use [`Rc4::try_new`] to handle that error
    /// without panicking.
    pub fn new(key: &[u8]) -> Self {
        Self::try_new(key).expect("RC4 key must not be empty")
    }

    /// Initializes RC4 state from a non-empty key.
    pub fn try_new(key: &[u8]) -> Result<Self, IptError> {
        if key.is_empty() {
            return Err(IptError::EmptyRc4Key);
        }

        let mut array = [0u8; 256];
        for (index, slot) in array.iter_mut().enumerate() {
            *slot = index as u8;
        }

        let mut j = 0u8;
        let mut key_index = 0usize;
        for index in 0..256 {
            let a = array[index];
            j = j.wrapping_add(a).wrapping_add(key[key_index]);
            array.swap(index, j as usize);

            key_index += 1;
            if key_index >= key.len() {
                key_index = 0;
            }
        }

        Ok(Self { i: 0, j: 0, array })
    }

    /// XORs the next keystream bytes with `buffer` in place.
    ///
    /// Because RC4 is a stream cipher, applying the same keystream to the
    /// resulting ciphertext with a fresh identically keyed state decrypts it.
    pub fn apply_keystream(&mut self, buffer: &mut [u8]) {
        let mut i = self.i;
        let mut j = self.j;

        for byte in buffer {
            i = i.wrapping_add(1);
            let a = self.array[i as usize];
            j = j.wrapping_add(a);
            let b = self.array[j as usize];

            self.array[i as usize] = b;
            self.array[j as usize] = a;

            *byte ^= self.array[a.wrapping_add(b) as usize];
        }

        self.i = i;
        self.j = j;
    }

    /// Returns the next keystream byte without modifying application data.
    pub fn next_keystream_byte(&mut self) -> u8 {
        let mut byte = [0];
        self.apply_keystream(&mut byte);
        byte[0]
    }
}
