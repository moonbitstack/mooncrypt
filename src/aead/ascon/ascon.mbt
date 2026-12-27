// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Ascon permutation and AEAD (NIST SP 800-232: Ascon-AEAD128 & Ascon-128a).

///|
pub let key_size : Int32 = 16

///|
pub let nonce_size : Int32 = 16

///|
pub let tag_size : Int32 = 16

///|
fn rotr64(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
fn load_le64(b : BytesView, off : Int32) -> UInt64 {
  let mut v = 0UL
  for i in 0..<8 {
    v = v | (b[off + i].to_uint64() << (i * 8))
  }
  v
}

///|
fn store_le64(out : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  for i in 0..<8 {
    out[off + i] = ((v >> (i * 8)) & 0xFFUL).to_byte()
  }
}

///|
let round_consts : FixedArray[UInt64] = [
  0xF0UL, 0xE1UL, 0xD2UL, 0xC3UL, 0xB4UL, 0xA5UL, 0x96UL, 0x87UL, 0x78UL, 0x69UL,
  0x5AUL, 0x4BUL,
]

///|
fn permute(s : FixedArray[UInt64], rounds : Int32) -> Unit {
  let start = 12 - rounds
  for r in start..<12 {
    s[2] = s[2] ^ round_consts[r]
    // Substitution layer
    s[0] = s[0] ^ s[4]
    s[4] = s[4] ^ s[3]
    s[2] = s[2] ^ s[1]
    let t0 = s[0] ^ (s[1].lnot() & s[2])
    let t1 = s[1] ^ (s[2].lnot() & s[3])
    let t2 = s[2] ^ (s[3].lnot() & s[4])
    let t3 = s[3] ^ (s[4].lnot() & s[0])
    let t4 = s[4] ^ (s[0].lnot() & s[1])
    s[1] = t1 ^ t0
    s[0] = t0 ^ t4
    s[3] = t3 ^ t2
    s[2] = t2.lnot()
    s[4] = t4
    // Linear diffusion layer
    s[0] = s[0] ^ rotr64(s[0], 19) ^ rotr64(s[0], 28)
    s[1] = s[1] ^ rotr64(s[1], 61) ^ rotr64(s[1], 39)
    s[2] = s[2] ^ rotr64(s[2], 1) ^ rotr64(s[2], 6)
    s[3] = s[3] ^ rotr64(s[3], 10) ^ rotr64(s[3], 17)
    s[4] = s[4] ^ rotr64(s[4], 7) ^ rotr64(s[4], 41)
  }
}

///|
fn init_state(
  iv : UInt64,
  k0 : UInt64,
  k1 : UInt64,
  nonce : BytesView,
) -> FixedArray[UInt64] {
  let n0 = load_le64(nonce, 0)
  let n1 = load_le64(nonce, 8)
  let s : FixedArray[UInt64] = [iv, k0, k1, n0, n1]
  permute(s, 12)
  s[3] = s[3] ^ k0
  s[4] = s[4] ^ k1
  s
}

///|
fn pad_word(data : BytesView, off : Int32, take : Int32) -> UInt64 {
  let mut w = 0UL
  for i in 0..<take {
    w = w | (data[off + i].to_uint64() << (i * 8))
  }
  w | (1UL << (take * 8))
}

///|
fn absorb_aad(
  s : FixedArray[UInt64],
  aad : BytesView,
  rate : Int32,
  pb : Int32,
) -> Unit {
  if aad.length() > 0 {
    let mut off = 0
    while off + rate <= aad.length() {
      s[0] = s[0] ^ load_le64(aad, off)
      if rate == 16 {
        s[1] = s[1] ^ load_le64(aad, off + 8)
      }
      permute(s, pb)
      off += rate
    }
    let rem = aad.length() - off
    if rate == 16 && rem >= 8 {
      s[0] = s[0] ^ load_le64(aad, off)
      s[1] = s[1] ^ pad_word(aad, off + 8, rem - 8)
    } else {
      s[0] = s[0] ^ pad_word(aad, off, rem)
    }
    permute(s, pb)
  }
  // Domain separation
  s[4] = s[4] ^ (1UL << 63)
}

///|
fn finalize_tag(
  s : FixedArray[UInt64],
  k0 : UInt64,
  k1 : UInt64,
  rate : Int32,
) -> Bytes {
  if rate == 16 {
    s[2] = s[2] ^ k0
    s[3] = s[3] ^ k1
  } else {
    s[1] = s[1] ^ k0
    s[2] = s[2] ^ k1
  }
  permute(s, 12)
  s[3] = s[3] ^ k0
  s[4] = s[4] ^ k1
  let tag : FixedArray[Byte] = FixedArray::make(16, b'\x00')
  store_le64(tag, 0, s[3])
  store_le64(tag, 8, s[4])
  Bytes::from_array(tag[:])
}

///|
/// NIST SP 800-232 `Ascon-AEAD128` (128-bit rate, 12/8 rounds).
struct Ascon128 {
  k0 : UInt64
  k1 : UInt64
}

///|
pub fn Ascon128::new(key : BytesView) -> Ascon128 raise @spec.Broken {
  guard key.length() == key_size else {
    raise @spec.Broken::Size(want=key_size, got=key.length())
  }
  { k0: load_le64(key, 0), k1: load_le64(key, 8), }
}

///|
/// `Ascon-128a` (128-bit key, 128-bit nonce, 128-bit rate, 12/8 rounds).
struct Ascon128a {
  k0 : UInt64
  k1 : UInt64
}

///|
pub fn Ascon128a::new(key : BytesView) -> Ascon128a raise @spec.Broken {
  guard key.length() == key_size else {
    raise @spec.Broken::Size(want=key_size, got=key.length())
  }
  { k0: load_le64(key, 0), k1: load_le64(key, 8), }
}

///|
fn aead_seal(
  iv : UInt64,
  k0 : UInt64,
  k1 : UInt64,
  rate : Int32,
  pb : Int32,
  nonce : BytesView,
  plain : BytesView,
  aad : BytesView,
) -> Bytes {
  let s = init_state(iv, k0, k1, nonce)
  absorb_aad(s, aad, rate, pb)
  let ct : FixedArray[Byte] = FixedArray::make(plain.length() + 16, b'\x00')
  let mut off = 0
  while off + rate <= plain.length() {
    s[0] = s[0] ^ load_le64(plain, off)
    store_le64(ct, off, s[0])
    if rate == 16 {
      s[1] = s[1] ^ load_le64(plain, off + 8)
      store_le64(ct, off + 8, s[1])
    }
    permute(s, pb)
    off += rate
  }
  let rem = plain.length() - off
  if rate == 16 && rem >= 8 {
    s[0] = s[0] ^ load_le64(plain, off)
    store_le64(ct, off, s[0])
    let r2 = rem - 8
    s[1] = s[1] ^ pad_word(plain, off + 8, r2)
    for i in 0..<r2 {
      ct[off + 8 + i] = ((s[1] >> (i * 8)) & 0xFFUL).to_byte()
    }
  } else {
    s[0] = s[0] ^ pad_word(plain, off, rem)
    for i in 0..<rem {
      ct[off + i] = ((s[0] >> (i * 8)) & 0xFFUL).to_byte()
    }
  }
  let tag = finalize_tag(s, k0, k1, rate)
  for i in 0..<16 {
    ct[plain.length() + i] = tag[i]
  }
  Bytes::from_array(ct[:])
}

///|
fn aead_open(
  iv : UInt64,
  k0 : UInt64,
  k1 : UInt64,
  rate : Int32,
  pb : Int32,
  nonce : BytesView,
  cipher : BytesView,
  aad : BytesView,
) -> Bytes raise @spec.Broken {
  guard nonce.length() == nonce_size else {
    raise @spec.Broken::Size(want=nonce_size, got=nonce.length())
  }
  guard cipher.length() >= tag_size else {
    raise @spec.Broken::Size(want=tag_size, got=cipher.length())
  }
  let pt_len = cipher.length() - 16
  let s = init_state(iv, k0, k1, nonce)
  absorb_aad(s, aad, rate, pb)
  let pt : FixedArray[Byte] = FixedArray::make(pt_len, b'\x00')
  let mut off = 0
  while off + rate <= pt_len {
    let c0 = load_le64(cipher, off)
    store_le64(pt, off, s[0] ^ c0)
    s[0] = c0
    if rate == 16 {
      let c1 = load_le64(cipher, off + 8)
      store_le64(pt, off + 8, s[1] ^ c1)
      s[1] = c1
    }
    permute(s, pb)
    off += rate
  }
  let rem = pt_len - off
  if rate == 16 && rem >= 8 {
    let c0 = load_le64(cipher, off)
    store_le64(pt, off, s[0] ^ c0)
    s[0] = c0
    let r2 = rem - 8
    let mut cw = 0UL
    let mut mask = 0UL
    for i in 0..<r2 {
      cw = cw | (cipher[off + 8 + i].to_uint64() << (i * 8))
      pt[off + 8 + i] = (((s[1] >> (i * 8)) ^ cipher[off + 8 + i].to_uint64()) &
      0xFFUL).to_byte()
      mask = mask | (0xFFUL << (i * 8))
    }
    s[1] = (s[1] & mask.lnot()) ^ cw ^ (1UL << (r2 * 8))
  } else {
    let mut cw = 0UL
    let mut mask = 0UL
    for i in 0..<rem {
      cw = cw | (cipher[off + i].to_uint64() << (i * 8))
      pt[off + i] = (((s[0] >> (i * 8)) ^ cipher[off + i].to_uint64()) & 0xFFUL).to_byte()
      mask = mask | (0xFFUL << (i * 8))
    }
    s[0] = (s[0] & mask.lnot()) ^ cw ^ (1UL << (rem * 8))
  }
  let tag = finalize_tag(s, k0, k1, rate)
  guard @spec.eq(tag[:], cipher[pt_len:cipher.length()]) else {
    raise @spec.Broken::Tag
  }
  Bytes::from_array(pt[:])
}

///|
pub fn Ascon128::seal(
  self : Ascon128,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  aead_seal(0x00001000808c0001UL, self.k0, self.k1, 16, 8, nonce, plain, aad)
}

///|
pub fn Ascon128::open(
  self : Ascon128,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  aead_open(0x00001000808c0001UL, self.k0, self.k1, 16, 8, nonce, cipher, aad)
}

///|
pub impl @spec.Aead for Ascon128 with fn seal(
  self : Ascon128,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  self.seal(nonce~, plain~, aad~)
}

///|
pub impl @spec.Aead for Ascon128 with fn open(
  self : Ascon128,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  self.open(nonce~, cipher~, aad~)
}

///|
pub fn Ascon128a::seal(
  self : Ascon128a,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  aead_seal(0x00001000808c0001UL, self.k0, self.k1, 16, 8, nonce, plain, aad)
}

///|
pub fn Ascon128a::open(
  self : Ascon128a,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  aead_open(0x00001000808c0001UL, self.k0, self.k1, 16, 8, nonce, cipher, aad)
}

///|
pub impl @spec.Aead for Ascon128a with fn seal(
  self : Ascon128a,
  nonce~ : BytesView,
  plain~ : BytesView,
  aad~ : BytesView,
) -> Bytes {
  self.seal(nonce~, plain~, aad~)
}

///|
pub impl @spec.Aead for Ascon128a with fn open(
  self : Ascon128a,
  nonce~ : BytesView,
  cipher~ : BytesView,
  aad~ : BytesView,
) -> Bytes raise @spec.Broken {
  self.open(nonce~, cipher~, aad~)
}
