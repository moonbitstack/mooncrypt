// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// AEAD_AES_128_GCM_SIV and AEAD_AES_256_GCM_SIV (RFC 8452).
// Nonce-misuse-resistant authenticated encryption using POLYVAL over GF(2^128).

///|
/// Nonce length in bytes (96 bits).
pub let nonce_size : Int32 = 12

///|
/// Authentication tag length in bytes (128 bits).
pub let tag_size : Int32 = 16

///|
/// An AES-GCM-SIV key schedule (128-bit or 256-bit).
struct GcmSiv {
  key_len : Int32
  aes : @aes.Cipher
}

///|
/// Construct an `AES-GCM-SIV` instance for a 16-byte or 32-byte key.
pub fn GcmSiv::new(key : BytesView) -> GcmSiv raise @spec.Broken {
  guard key.length() == 16 || key.length() == 32 else {
    raise @spec.Broken::Size(want=16, got=key.length())
  }
  let aes = @aes.Cipher::new(key)
  { key_len: key.length(), aes, }
}

///|
fn read_le64(b : BytesView, off : Int32) -> UInt64 {
  let mut v = 0UL
  for i in 0..<8 {
    v = v | (b[off + i].to_uint64() << (i * 8))
  }
  v
}

///|
fn write_le64(out : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  for i in 0..<8 {
    out[off + i] = ((v >> (i * 8)) & 0xFFUL).to_byte()
  }
}

///|
fn read_le32(b : BytesView, off : Int32) -> UInt32 {
  b[off].to_uint() |
  (b[off + 1].to_uint() << 8) |
  (b[off + 2].to_uint() << 16) |
  (b[off + 3].to_uint() << 24)
}

///|
fn write_le32(out : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  for i in 0..<4 {
    out[off + i] = ((v >> (i * 8)) & 0xFFU).to_byte()
  }
}

///|
/// Multiply two 128-bit little-endian elements in GF(2^128) modulo
/// `x^128 + x^127 + x^126 + x^121 + 1` (POLYVAL, RFC 8452 §3).
/// Computes `a * b * x^-128` via schoolbook carry-less multiply + Montgomery reduction.
fn dot(a : FixedArray[Byte], b : BytesView) -> Unit {
  let a0 = read_le64(Bytes::from_array(a[:])[:], 0)
  let a1 = read_le64(Bytes::from_array(a[:])[:], 8)
  let b0 = read_le64(b, 0)
  let b1 = read_le64(b, 8)
  // Schoolbook multiplication of (a0, a1) * (b0, b1) -> 256-bit (r0, r1, r2, r3)
  let mut r0 = 0UL
  let mut r1 = 0UL
  let mut r2 = 0UL
  let mut r3 = 0UL
  // Multiply b into shifting a
  for i in 0..<64 {
    let bit = (b0 >> i) & 1UL
    if bit != 0UL {
      if i == 0 {
        r0 = r0 ^ a0
        r1 = r1 ^ a1
      } else {
        r0 = r0 ^ (a0 << i)
        r1 = r1 ^ (a0 >> (64 - i)) ^ (a1 << i)
        r2 = r2 ^ (a1 >> (64 - i))
      }
    }
  }
  for i in 0..<64 {
    let bit = (b1 >> i) & 1UL
    if bit != 0UL {
      if i == 0 {
        r1 = r1 ^ a0
        r2 = r2 ^ a1
      } else {
        r1 = r1 ^ (a0 << i)
        r2 = r2 ^ (a0 >> (64 - i)) ^ (a1 << i)
        r3 = r3 ^ (a1 >> (64 - i))
      }
    }
  }
  // Constant-time Montgomery reduction mod p(x) = x^128 + x^127 + x^126 + x^121 + 1
  // Bits: 0 (r0), 121/126/127 (r1: 57, 62, 63), 128 (r2: 0).
  let p1 = (1UL << 57) | (1UL << 62) | (1UL << 63)
  for _ in 0..<128 {
    let m = 0UL - (r0 & 1UL)
    r0 = r0 ^ (m & 1UL)
    r1 = r1 ^ (m & p1)
    r2 = r2 ^ (m & 1UL)
    r0 = (r0 >> 1) | (r1 << 63)
    r1 = (r1 >> 1) | (r2 << 63)
    r2 = (r2 >> 1) | (r3 << 63)
    r3 = r3 >> 1
  }
  write_le64(a, 0, r0)
  write_le64(a, 8, r1)
}

///|
/// Compute POLYVAL(h, data) over arbitrary-length `data` (zero-padded to 16-byte blocks).
pub fn polyval(h : BytesView, data : BytesView) -> Bytes {
  let acc : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  let blk : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < data.length() {
    let left = data.length() - off
    let take = if left < 16 { left } else { 16 }
    for i in 0..<16 {
      blk[i] = if i < take { data[off + i] } else { b'\x00' }
      acc[i] = acc[i] ^ blk[i]
    }
    dot(acc, h)
    off += 16
  }
  Bytes::from_array(acc[:])
}

///|
fn derive_keys(
  aes : @aes.Cipher,
  key_len : Int32,
  nonce : BytesView,
) -> (Bytes, Bytes) {
  let auth_key : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  let enc_key : FixedArray[Byte] = FixedArray::make(key_len, b'\x00')
  let blk : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  for i in 0..<12 {
    blk[4 + i] = nonce[i]
  }
  let mut counter = 0U
  for i in 0..<2 {
    write_le32(blk, 0, counter)
    let out = aes.encrypt(Bytes::from_array(blk[:])[:])
    for j in 0..<8 {
      auth_key[i * 8 + j] = out[j]
    }
    counter += 1U
  }
  let enc_blocks = key_len / 8
  for i in 0..<enc_blocks {
    write_le32(blk, 0, counter)
    let out = aes.encrypt(Bytes::from_array(blk[:])[:])
    for j in 0..<8 {
      enc_key[i * 8 + j] = out[j]
    }
    counter += 1U
  }
  (Bytes::from_array(auth_key[:]), Bytes::from_array(enc_key[:]))
}

///|
fn compute_tag(
  enc_aes : @aes.Cipher,
  auth_key : BytesView,
  nonce : BytesView,
  aad : BytesView,
  plain : BytesView,
) -> Bytes {
  let s : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  let blk : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  // Absorb AAD padded to 16 bytes
  let mut off = 0
  while off < aad.length() {
    let left = aad.length() - off
    let take = if left < 16 { left } else { 16 }
    for i in 0..<16 {
      s[i] = s[i] ^ (if i < take { aad[off + i] } else { b'\x00' })
    }
    dot(s, auth_key)
    off += 16
  }
  // Absorb plaintext padded to 16 bytes
  off = 0
  while off < plain.length() {
    let left = plain.length() - off
    let take = if left < 16 { left } else { 16 }
    for i in 0..<16 {
      s[i] = s[i] ^ (if i < take { plain[off + i] } else { b'\x00' })
    }
    dot(s, auth_key)
    off += 16
  }
  // Absorb lengths block: bit length of AAD || bit length of plaintext (LE64 each)
  write_le64(blk, 0, aad.length().to_uint64() * 8UL)
  write_le64(blk, 8, plain.length().to_uint64() * 8UL)
  for i in 0..<16 {
    s[i] = s[i] ^ blk[i]
  }
  dot(s, auth_key)
  // XOR with nonce and clear MSB of last byte
  for i in 0..<12 {
    s[i] = s[i] ^ nonce[i]
  }
  s[15] = s[15] & b'\x7F'
  enc_aes.encrypt(Bytes::from_array(s[:])[:])
}

///|
fn ctr_crypt(
  enc_aes : @aes.Cipher,
  tag : BytesView,
  input : BytesView,
) -> Bytes {
  let ctr : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  for i in 0..<16 {
    ctr[i] = tag[i]
  }
  ctr[15] = ctr[15] | b'\x80'
  let out : FixedArray[Byte] = FixedArray::make(input.length(), b'\x00')
  let mut off = 0
  while off < input.length() {
    let ks = enc_aes.encrypt(Bytes::from_array(ctr[:])[:])
    let left = input.length() - off
    let take = if left < 16 { left } else { 16 }
    for i in 0..<take {
      out[off + i] = (input[off + i].to_int() ^ ks[i].to_int()).to_byte()
    }
    let c = read_le32(Bytes::from_array(ctr[:])[:], 0) + 1U
    write_le32(ctr, 0, c)
    off += 16
  }
  Bytes::from_array(out[:])
}

///|
/// Seal `plain` with `nonce` and `aad`, returning `ciphertext || tag`.
pub fn GcmSiv::seal(
  self : GcmSiv,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  guard nonce.length() == nonce_size else {
    abort("gcmsiv: nonce must be 12 bytes")
  }
  let (auth_key, enc_key) = derive_keys(self.aes, self.key_len, nonce)
  let enc_aes = @aes.Cipher::new(enc_key[:]) catch {
    _ => abort("gcmsiv: invalid derived key")
  }
  defer enc_aes.wipe()
  let tag = compute_tag(enc_aes, auth_key[:], nonce, aad, plain)
  let ct = ctr_crypt(enc_aes, tag[:], plain)
  let buf = Buffer(capacity=ct.length() + 16)
  buf.write_bytesview(ct[:])
  buf.write_bytesview(tag[:])
  buf.to_bytes()
}

///|
/// Open `cipher` (`ciphertext || tag`) with `nonce` and `aad`.
pub fn GcmSiv::open(
  self : GcmSiv,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  guard nonce.length() == nonce_size else {
    raise @spec.Broken::Size(want=nonce_size, got=nonce.length())
  }
  guard cipher.length() >= tag_size else {
    raise @spec.Broken::Size(want=tag_size, got=cipher.length())
  }
  let ct_len = cipher.length() - tag_size
  let ct = cipher[0:ct_len]
  let tag = cipher[ct_len:cipher.length()]
  let (auth_key, enc_key) = derive_keys(self.aes, self.key_len, nonce)
  let enc_aes = @aes.Cipher::new(enc_key[:]) catch {
    _ => abort("gcmsiv: invalid derived key")
  }
  defer enc_aes.wipe()
  let plain = ctr_crypt(enc_aes, tag, ct)
  let expected = compute_tag(enc_aes, auth_key[:], nonce, aad, plain[:])
  guard @spec.eq(expected[:], tag) else { raise @spec.Broken::Tag }
  plain
}

///|
pub impl @spec.Aead for GcmSiv with fn seal(
  self : GcmSiv,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  self.seal(nonce~, plain~, aad~)
}

///|
pub impl @spec.Aead for GcmSiv with fn open(
  self : GcmSiv,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  self.open(nonce~, cipher~, aad~)
}
