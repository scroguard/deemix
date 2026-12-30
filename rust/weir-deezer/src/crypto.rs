//! Pure safe-Rust Blowfish-CBC stripe decryption for Deezer media streams.
//!
//! Deezer encrypts every first `2048`-byte block of each `6144`-byte (`3 * 2048`) stripe using
//! Blowfish in CBC mode with zero padding, fixed IV `[0, 1, 2, 3, 4, 5, 6, 7]`, and a 16-byte
//! key derived from `MD5(track_id)` XORed with Deezer's public client constant. The remaining
//! `4096` bytes of each stripe are transmitted in the clear.
//!
//! Unlike `deemix`'s JS decrypter (which copies buffers repeatedly with `Buffer.concat`),
//! [`StripeDecoder`] uses a single fixed 6 KiB staging buffer and decrypts in-place.

use blowfish::Blowfish;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use md5::{Digest, Md5};

/// Fixed 8-byte IV used for every encrypted 2048-byte stripe block.
pub const BLOWFISH_IV: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

/// Number of encrypted bytes at the start of each stripe.
pub const ENCRYPTED_CHUNK_SIZE: usize = 2048;

/// Total stripe length (`2048` encrypted + `4096` clear).
pub const STRIPE_SIZE: usize = ENCRYPTED_CHUNK_SIZE * 3;

const KEY_SECRET: &[u8; 16] = b"g4el58wc0zvf9na1";

type BlowfishCbcDec = cbc::Decryptor<Blowfish>;
type BlowfishCbcEnc = cbc::Encryptor<Blowfish>;

/// Derives the 16-byte Blowfish key for `track_id`.
#[must_use]
pub fn generate_blowfish_key(track_id: u64) -> [u8; 16] {
    let id_str = track_id.to_string();
    let digest = Md5::digest(id_str.as_bytes());
    let hex_digest = hex_lower(&digest);
    let hex_bytes = hex_digest.as_bytes();
    let mut key = [0u8; 16];
    for i in 0..16 {
        key[i] = hex_bytes[i] ^ hex_bytes[i + 16] ^ KEY_SECRET[i];
    }
    key
}

fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decrypts a single 2048-byte block in place with Blowfish-CBC (resetting IV per block).
pub fn decrypt_blowfish_cbc_chunk(key: &[u8; 16], block: &mut [u8]) {
    debug_assert_eq!(block.len() % 8, 0);
    let dec = BlowfishCbcDec::new_from_slices(key, &BLOWFISH_IV).expect("valid 16-byte key and IV");
    let _ = dec
        .decrypt_padded_mut::<NoPadding>(block)
        .expect("block length is a multiple of 8 bytes");
}

/// Encrypts a single 2048-byte block in place with Blowfish-CBC (used for tests & fake servers).
pub fn encrypt_blowfish_cbc_chunk(key: &[u8; 16], block: &mut [u8]) {
    debug_assert_eq!(block.len() % 8, 0);
    let enc = BlowfishCbcEnc::new_from_slices(key, &BLOWFISH_IV).expect("valid 16-byte key and IV");
    let len = block.len();
    let _ = enc
        .encrypt_padded_mut::<NoPadding>(block, len)
        .expect("block length is a multiple of 8 bytes");
}

/// Encrypts an entire payload into Deezer's 6 KiB striped format (for fake-server tests).
#[must_use]
pub fn encrypt_striped_payload(track_id: u64, plaintext: &[u8]) -> Vec<u8> {
    let key = generate_blowfish_key(track_id);
    let mut out = plaintext.to_vec();
    for stripe in out.chunks_mut(STRIPE_SIZE) {
        if stripe.len() >= ENCRYPTED_CHUNK_SIZE {
            encrypt_blowfish_cbc_chunk(&key, &mut stripe[..ENCRYPTED_CHUNK_SIZE]);
        }
    }
    out
}

/// Incremental, fixed-buffer streaming decoder for Deezer media streams.
///
/// Handles arbitrary network chunk boundaries, optional encryption, and leading-zero depadding
/// (while preserving MP4 `ftyp` box headers whose first 4 bytes begin with `0x00`).
pub struct StripeDecoder {
    key: Option<[u8; 16]>,
    buf: [u8; STRIPE_SIZE],
    filled: usize,
    at_start: bool,
}

impl StripeDecoder {
    /// Creates a decoder for an encrypted (`/mobile/` or `/media/`) track stream.
    #[must_use]
    pub fn encrypted(track_id: u64) -> Self {
        Self {
            key: Some(generate_blowfish_key(track_id)),
            buf: [0u8; STRIPE_SIZE],
            filled: 0,
            at_start: true,
        }
    }

    /// Creates a pass-through decoder (still performs leading-zero depadding).
    #[must_use]
    pub fn unencrypted() -> Self {
        Self {
            key: None,
            buf: [0u8; STRIPE_SIZE],
            filled: 0,
            at_start: true,
        }
    }

    /// Feeds incoming bytes into the decoder, invoking `emit` with each decoded slice.
    pub fn push<E, F>(&mut self, mut input: &[u8], mut emit: F) -> Result<(), E>
    where
        F: FnMut(&[u8]) -> Result<(), E>,
    {
        if self.key.is_none() {
            if !input.is_empty() {
                let slice = self.depad_if_start(input);
                if !slice.is_empty() {
                    emit(slice)?;
                }
            }
            return Ok(());
        }

        while !input.is_empty() {
            let need = STRIPE_SIZE - self.filled;
            let take = need.min(input.len());
            self.buf[self.filled..self.filled + take].copy_from_slice(&input[..take]);
            self.filled += take;
            input = &input[take..];

            if self.filled == STRIPE_SIZE {
                let key = self.key.expect("checked above");
                decrypt_blowfish_cbc_chunk(&key, &mut self.buf[..ENCRYPTED_CHUNK_SIZE]);
                let slice = depad_start(&self.buf[..STRIPE_SIZE], &mut self.at_start);
                if !slice.is_empty() {
                    emit(slice)?;
                }
                self.filled = 0;
            }
        }
        Ok(())
    }

    /// Flushes any trailing partial stripe at EOF.
    pub fn finish<E, F>(&mut self, mut emit: F) -> Result<(), E>
    where
        F: FnMut(&[u8]) -> Result<(), E>,
    {
        if self.filled == 0 {
            return Ok(());
        }
        let n = self.filled;
        if let Some(key) = self.key
            && n >= ENCRYPTED_CHUNK_SIZE
        {
            decrypt_blowfish_cbc_chunk(&key, &mut self.buf[..ENCRYPTED_CHUNK_SIZE]);
        }
        let slice = depad_start(&self.buf[..n], &mut self.at_start);
        if !slice.is_empty() {
            emit(slice)?;
        }
        self.filled = 0;
        Ok(())
    }

    fn depad_if_start<'a>(&mut self, chunk: &'a [u8]) -> &'a [u8] {
        depad_start(chunk, &mut self.at_start)
    }
}

fn depad_start<'a>(chunk: &'a [u8], at_start: &mut bool) -> &'a [u8] {
    if !*at_start {
        return chunk;
    }
    *at_start = false;
    if chunk.first() == Some(&0) && chunk.get(4..8) != Some(b"ftyp") {
        let first_nonzero = chunk.iter().position(|&b| b != 0).unwrap_or(chunk.len());
        &chunk[first_nonzero..]
    } else {
        chunk
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact byte-for-byte cross-check against `deemix`'s `blowfish.cjs` + `generateBlowfishKey`.
    #[test]
    fn matches_deemix_js_blowfish_key_and_cbc_vectors() {
        let key = generate_blowfish_key(3_135_556);
        assert_eq!(hex_lower(&key), "6c6c666b39662c37652575603c643439");

        let mut block = [0u8; ENCRYPTED_CHUNK_SIZE];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        let original = block;
        encrypt_blowfish_cbc_chunk(&key, &mut block);

        assert_eq!(
            hex_lower(&block[..32]),
            "7e99b5b99f1893d19308e445306697f3d4dcd59d354bf60f0b0cb29475b9b7de"
        );
        assert_eq!(
            hex_lower(&block[2016..2048]),
            "f874022d8bbc773c8a326afefbb18601d3b70275aa99e248ef03a6a99f0b436a"
        );

        decrypt_blowfish_cbc_chunk(&key, &mut block);
        assert_eq!(block, original);
    }

    #[test]
    fn stripe_decoder_handles_arbitrary_chunk_sizes_and_tails() {
        let track_id = 3_135_556;
        // 2 full stripes + a 2500-byte tail (>= 2048 so its first 2048 bytes are encrypted).
        let mut plaintext = Vec::with_capacity(STRIPE_SIZE * 2 + 2500);
        plaintext.extend_from_slice(b"fLaC");
        while plaintext.len() < STRIPE_SIZE * 2 + 2500 {
            plaintext.push(((plaintext.len() * 17 + 3) & 0xff) as u8);
        }
        let encrypted = encrypt_striped_payload(track_id, &plaintext);

        for chunk_size in [1usize, 7, 513, 2048, 6144, 16384] {
            let mut dec = StripeDecoder::encrypted(track_id);
            let mut out = Vec::new();
            for chunk in encrypted.chunks(chunk_size) {
                dec.push::<(), _>(chunk, |s| {
                    out.extend_from_slice(s);
                    Ok(())
                })
                .unwrap();
            }
            dec.finish::<(), _>(|s| {
                out.extend_from_slice(s);
                Ok(())
            })
            .unwrap();
            assert_eq!(out, plaintext, "failed for chunk_size={chunk_size}");
        }
    }

    #[test]
    fn stripe_decoder_strips_leading_zero_padding_but_preserves_mp4_ftyp() {
        let mut mp3_padded = vec![0u8; 12];
        mp3_padded.extend_from_slice(b"ID3\x04\x00test");
        let mut dec = StripeDecoder::unencrypted();
        let mut out = Vec::new();
        dec.push::<(), _>(&mp3_padded, |s| {
            out.extend_from_slice(s);
            Ok(())
        })
        .unwrap();
        assert_eq!(out, b"ID3\x04\x00test");

        let mp4_box = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00";
        let mut dec2 = StripeDecoder::unencrypted();
        let mut out2 = Vec::new();
        dec2.push::<(), _>(mp4_box, |s| {
            out2.extend_from_slice(s);
            Ok(())
        })
        .unwrap();
        assert_eq!(out2, mp4_box);
    }
}
