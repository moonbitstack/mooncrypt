// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha / libsodium).
// Uses HChaCha20 to derive a per-nonce 256-bit subkey from the first 16 bytes
// of the 24-byte nonce, then seals/opens with standard ChaCha20-Poly1305.

///|
/// Key length in bytes (256 bits).
pub let key_size : Int32 = 32

///|
/// Extended nonce length in bytes (192 bits).
pub let nonce_size : Int32 = 24

///|
/// Authentication tag length in bytes (128 bits).
pub let tag_size : Int32 = 16

///|
/// An `XChaCha20-Poly1305` key.
struct XChaChaPoly {
  key : Bytes
}

///|
/// Construct an `XChaCha20-Poly1305` instance from a 32-byte key.
pub fn XChaChaPoly::new(key : BytesView) -> XChaChaPoly raise @spec.Broken {
  guard key.length() == key_size else {
    raise @spec.Broken::Size(want=key_size, got=key.length())
  }
  { key: key.to_owned(), }
}

///|
fn derive_subkey_and_nonce(
  key : BytesView,
  nonce : BytesView,
) -> (Bytes, Bytes) {
  let subkey = @chacha20.hchacha20(key, nonce[0:16]) catch {
    _ => abort("xchacha: invalid key or nonce for hchacha20")
  }
  let subnonce : FixedArray[Byte] = FixedArray::make(12, b'\x00')
  for i in 0..<8 {
    subnonce[4 + i] = nonce[16 + i]
  }
  (subkey, Bytes::from_array(subnonce[:]))
}

///|
/// Seal `plain` with a 24-byte `nonce` and associated data `aad`.
pub fn XChaChaPoly::seal(
  self : XChaChaPoly,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  guard nonce.length() == nonce_size else {
    abort("xchacha: nonce must be 24 bytes")
  }
  let (subkey, subnonce) = derive_subkey_and_nonce(self.key[:], nonce)
  let inner = @chachapoly.ChaChaPoly::new(subkey[:]) catch {
    _ => abort("xchacha: invalid subkey")
  }
  inner.seal(nonce=subnonce[:], plain~, aad~)
}

///|
/// Open `cipher` (`ciphertext || tag`) with a 24-byte `nonce` and `aad`.
pub fn XChaChaPoly::open(
  self : XChaChaPoly,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  guard nonce.length() == nonce_size else {
    raise @spec.Broken::Size(want=nonce_size, got=nonce.length())
  }
  let (subkey, subnonce) = derive_subkey_and_nonce(self.key[:], nonce)
  let inner = @chachapoly.ChaChaPoly::new(subkey[:])
  inner.open(nonce=subnonce[:], cipher~, aad~)
}

///|
pub impl @spec.Aead for XChaChaPoly with fn seal(
  self : XChaChaPoly,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  self.seal(nonce~, plain~, aad~)
}

///|
pub impl @spec.Aead for XChaChaPoly with fn open(
  self : XChaChaPoly,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  self.open(nonce~, cipher~, aad~)
}
