// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
const KW_IV : UInt64 = 0xA6A6A6A6A6A6A6A6UL

///|
const KWP_IV_PREFIX : UInt64 = 0xA65959A6UL

///|
fn be_u64(b : BytesView, at : Int32) -> UInt64 {
  (b[at].to_uint64() << 56) |
  (b[at + 1].to_uint64() << 48) |
  (b[at + 2].to_uint64() << 40) |
  (b[at + 3].to_uint64() << 32) |
  (b[at + 4].to_uint64() << 24) |
  (b[at + 5].to_uint64() << 16) |
  (b[at + 6].to_uint64() << 8) |
  b[at + 7].to_uint64()
}

///|
fn put_be_u64(out : FixedArray[Byte], at : Int32, v : UInt64) -> Unit {
  out[at] = ((v >> 56) & 0xFFUL).to_byte()
  out[at + 1] = ((v >> 48) & 0xFFUL).to_byte()
  out[at + 2] = ((v >> 40) & 0xFFUL).to_byte()
  out[at + 3] = ((v >> 32) & 0xFFUL).to_byte()
  out[at + 4] = ((v >> 24) & 0xFFUL).to_byte()
  out[at + 5] = ((v >> 16) & 0xFFUL).to_byte()
  out[at + 6] = ((v >> 8) & 0xFFUL).to_byte()
  out[at + 7] = (v & 0xFFUL).to_byte()
}

///|
/// RFC 3394 AES Key Wrap (`KW`) and RFC 5649 AES Key Wrap with Padding (`KWP`).
struct KeyWrap {
  cipher : @aes.Cipher
}

///|
/// Create an AES Key Wrap / KWP instance from a 16-, 24-, or 32-byte KEK.
pub fn KeyWrap::new(kek : BytesView) -> KeyWrap raise @spec.Broken {
  { cipher: @aes.Cipher::new(kek), }
}

///|
/// Wipe expanded AES round keys from memory.
pub fn KeyWrap::wipe(self : KeyWrap) -> Unit {
  self.cipher.wipe()
}

///|
fn KeyWrap::wrap_blocks(
  self : KeyWrap,
  iv : UInt64,
  plain : BytesView,
) -> Bytes {
  let n = plain.length() / 8
  let r : FixedArray[UInt64] = FixedArray::make(n, 0UL)
  for i = 0; i < n; i = i + 1 {
    r[i] = be_u64(plain, i * 8)
  }
  let mut a = iv
  let blk = FixedArray::make(16, b'\x00')
  for j = 0; j < 6; j = j + 1 {
    for i = 0; i < n; i = i + 1 {
      put_be_u64(blk, 0, a)
      put_be_u64(blk, 8, r[i])
      let enc = self.cipher.encrypt(Bytes::from_array(blk[:])[:])
      let t = (n * j + i + 1).to_uint64()
      a = be_u64(enc[:], 0) ^ t
      r[i] = be_u64(enc[:], 8)
    }
  }
  let out = FixedArray::make((n + 1) * 8, b'\x00')
  put_be_u64(out, 0, a)
  for i = 0; i < n; i = i + 1 {
    put_be_u64(out, (i + 1) * 8, r[i])
  }
  Bytes::from_array(out[:])
}

///|
fn KeyWrap::unwrap_blocks(
  self : KeyWrap,
  ct : BytesView,
) -> (UInt64, FixedArray[Byte]) {
  let n = ct.length() / 8 - 1
  let mut a = be_u64(ct, 0)
  let r : FixedArray[UInt64] = FixedArray::make(n, 0UL)
  for i = 0; i < n; i = i + 1 {
    r[i] = be_u64(ct, (i + 1) * 8)
  }
  let blk = FixedArray::make(16, b'\x00')
  for j = 5; j >= 0; j = j - 1 {
    for i = n - 1; i >= 0; i = i - 1 {
      let t = (n * j + i + 1).to_uint64()
      put_be_u64(blk, 0, a ^ t)
      put_be_u64(blk, 8, r[i])
      let dec = self.cipher.decrypt(Bytes::from_array(blk[:])[:])
      a = be_u64(dec[:], 0)
      r[i] = be_u64(dec[:], 8)
    }
  }
  let out = FixedArray::make(n * 8, b'\x00')
  for i = 0; i < n; i = i + 1 {
    put_be_u64(out, i * 8, r[i])
  }
  (a, out)
}

///|
/// RFC 3394 AES Key Wrap. `plaintext` must be at least 16 bytes and a multiple
/// of 8 bytes.
pub fn KeyWrap::wrap(
  self : KeyWrap,
  plaintext : BytesView,
) -> Bytes raise @spec.Broken {
  if plaintext.length() < 16 || plaintext.length() % 8 != 0 {
    raise @spec.Size(want=16, got=plaintext.length())
  }
  self.wrap_blocks(KW_IV, plaintext)
}

///|
/// RFC 3394 AES Key Unwrap with constant-time integrity check.
pub fn KeyWrap::unwrap(
  self : KeyWrap,
  ciphertext : BytesView,
) -> Bytes raise @spec.Broken {
  if ciphertext.length() < 24 || ciphertext.length() % 8 != 0 {
    raise @spec.Size(want=24, got=ciphertext.length())
  }
  let (a, out) = self.unwrap_blocks(ciphertext)
  let got = FixedArray::make(8, b'\x00')
  let want = FixedArray::make(8, b'\x00')
  put_be_u64(got, 0, a)
  put_be_u64(want, 0, KW_IV)
  if !@spec.eq(Bytes::from_array(got[:])[:], Bytes::from_array(want[:])[:]) {
    @spec.wipe(out)
    raise @spec.Tag
  }
  Bytes::from_array(out[:])
}

///|
/// RFC 5649 AES Key Wrap with Padding (`AES-KWP`) for any non-empty plaintext.
pub fn KeyWrap::wrap_pad(
  self : KeyWrap,
  plaintext : BytesView,
) -> Bytes raise @spec.Broken {
  let m = plaintext.length()
  if m <= 0 {
    raise @spec.Size(want=1, got=m)
  }
  let aiv = (KWP_IV_PREFIX << 32) | m.to_uint64()
  let pad = (8 - m % 8) % 8
  let padded_len = m + pad
  let q = FixedArray::make(padded_len, b'\x00')
  for i = 0; i < m; i = i + 1 {
    q[i] = plaintext[i]
  }
  if padded_len == 8 {
    let blk = FixedArray::make(16, b'\x00')
    put_be_u64(blk, 0, aiv)
    for i = 0; i < 8; i = i + 1 {
      blk[8 + i] = q[i]
    }
    return self.cipher.encrypt(Bytes::from_array(blk[:])[:])
  }
  self.wrap_blocks(aiv, Bytes::from_array(q[:])[:])
}

///|
/// RFC 5649 AES Key Unwrap with Padding (`AES-KWP`) verifying the AIV prefix,
/// plaintext length bounds, and zero padding octets in constant time.
pub fn KeyWrap::unwrap_pad(
  self : KeyWrap,
  ciphertext : BytesView,
) -> Bytes raise @spec.Broken {
  if ciphertext.length() < 16 || ciphertext.length() % 8 != 0 {
    raise @spec.Size(want=16, got=ciphertext.length())
  }
  let (a, q) = if ciphertext.length() == 16 {
    let dec = self.cipher.decrypt(ciphertext)
    let buf = FixedArray::make(8, b'\x00')
    for i = 0; i < 8; i = i + 1 {
      buf[i] = dec[8 + i]
    }
    (be_u64(dec[:], 0), buf)
  } else {
    self.unwrap_blocks(ciphertext)
  }
  let prefix_ok = a >> 32 == KWP_IV_PREFIX
  let mli = (a & 0xFFFFFFFFUL).to_int()
  let padded_len = q.length()
  let bounds_ok = mli > padded_len - 8 && mli <= padded_len && mli > 0
  if !prefix_ok || !bounds_ok {
    @spec.wipe(q)
    raise @spec.Tag
  }
  let mut pad_diff = 0
  for i = mli; i < padded_len; i = i + 1 {
    pad_diff = pad_diff | q[i].to_int()
  }
  if pad_diff != 0 {
    @spec.wipe(q)
    raise @spec.Tag
  }
  let res = FixedArray::make(mli, b'\x00')
  for i = 0; i < mli; i = i + 1 {
    res[i] = q[i]
  }
  @spec.wipe(q)
  Bytes::from_array(res[:])
}

///|
/// Convenience one-shot RFC 3394 AES Key Wrap.
pub fn wrap(kek : BytesView, plaintext : BytesView) -> Bytes raise @spec.Broken {
  let kw = KeyWrap::new(kek)
  let out = kw.wrap(plaintext)
  kw.wipe()
  out
}

///|
/// Convenience one-shot RFC 3394 AES Key Unwrap.
pub fn unwrap(
  kek : BytesView,
  ciphertext : BytesView,
) -> Bytes raise @spec.Broken {
  let kw = KeyWrap::new(kek)
  let out = kw.unwrap(ciphertext)
  kw.wipe()
  out
}

///|
/// Convenience one-shot RFC 5649 AES Key Wrap with Padding (`AES-KWP`).
pub fn wrap_pad(
  kek : BytesView,
  plaintext : BytesView,
) -> Bytes raise @spec.Broken {
  let kw = KeyWrap::new(kek)
  let out = kw.wrap_pad(plaintext)
  kw.wipe()
  out
}

///|
/// Convenience one-shot RFC 5649 AES Key Unwrap with Padding (`AES-KWP`).
pub fn unwrap_pad(
  kek : BytesView,
  ciphertext : BytesView,
) -> Bytes raise @spec.Broken {
  let kw = KeyWrap::new(kek)
  let out = kw.unwrap_pad(ciphertext)
  kw.wipe()
  out
}
