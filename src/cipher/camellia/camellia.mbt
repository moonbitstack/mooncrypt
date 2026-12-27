// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn f(x : UInt64, k : UInt64) -> UInt64 {
  let t = x ^ k
  let t1 = box1(byte_at(t, 56))
  let t2 = box2(byte_at(t, 48))
  let t3 = box3(byte_at(t, 40))
  let t4 = box4(byte_at(t, 32))
  let t5 = box2(byte_at(t, 24))
  let t6 = box3(byte_at(t, 16))
  let t7 = box4(byte_at(t, 8))
  let t8 = box1(byte_at(t, 0))
  let y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8
  let y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8
  let y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8
  let y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7
  let y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8
  let y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8
  let y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8
  let y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7
  (y1.to_uint64() << 56) |
  (y2.to_uint64() << 48) |
  (y3.to_uint64() << 40) |
  (y4.to_uint64() << 32) |
  (y5.to_uint64() << 24) |
  (y6.to_uint64() << 16) |
  (y7.to_uint64() << 8) |
  y8.to_uint64()
}

///|
/// The FL function (RFC 3713 §2.4.2).
///
/// It is not a permutation of the round function's kind: it multiplies half the
/// word by a subkey-dependent value before xoring, which is linear over GF(2) but
/// not over the byte structure — and that is exactly the property that lets six
/// rounds of FL/FLINV stand in for several Feistel rounds against meet-in-the
/// middle.
fn fl(x : UInt64, k : UInt64) -> UInt64 {
  let mut x1 = (x >> 32).to_uint()
  let mut x2 = x.to_uint()
  let k1 = (k >> 32).to_uint()
  let k2 = k.to_uint()
  x2 = x2 ^ rotl(x1 & k1, 1)
  x1 = x1 ^ (x2 | k2)
  (x1.to_uint64() << 32) | x2.to_uint64()
}

///|
/// The inverse of [`fl`], which is why the two can be interleaved without the
/// network losing invertibility.
fn flinv(x : UInt64, k : UInt64) -> UInt64 {
  let mut x1 = (x >> 32).to_uint()
  let mut x2 = x.to_uint()
  let k1 = (k >> 32).to_uint()
  let k2 = k.to_uint()
  x1 = x1 ^ (x2 | k2)
  x2 = x2 ^ rotl(x1 & k1, 1)
  (x1.to_uint64() << 32) | x2.to_uint64()
}

///|
/// Rotate a 128-bit value left, which is how every subkey in the schedule is
/// reached.
fn Wide::rol(self : Wide, n : Int32) -> Wide {
  let n = (n % 128 + 128) % 128
  if n == 0 {
    self
  } else if n < 64 {
    {
      hi: (self.hi << n) | (self.lo >> (64 - n)),
      lo: (self.lo << n) | (self.hi >> (64 - n)),
    }
  } else if n == 64 {
    { hi: self.lo, lo: self.hi, }
  } else {
    let m = n - 64
    {
      hi: (self.lo << m) | (self.hi >> (64 - m)),
      lo: (self.hi << m) | (self.lo >> (64 - m)),
    }
  }
}

///|
/// The left half of a rotated word — one 64-bit subkey.
fn left(v : Wide, n : Int32) -> UInt64 {
  v.rol(n).hi
}

///|
/// The right half of a rotated word — the other 64-bit subkey.
fn right(v : Wide, n : Int32) -> UInt64 {
  v.rol(n).lo
}

///|
/// The key schedule (RFC 3713 §2.2).
///
/// KL is the leftmost 128 bits of the key. KR is the rest of it, except that a
/// 192-bit key has only 64 bits of remainder, so those are followed by their own
/// complement — a trick that keeps KR 128 bits wide without inventing key
/// material. KA and KB are then derived by running the round function a few
/// times over KL, KR and the sigma constants.
pub fn Cipher::new(key : BytesView) -> Cipher raise @spec.Broken {
  let size = key.length()
  // `want` reports the longest accepted length; all three are valid, so this is
  // the only honest single number to give.
  guard size == 16 || size == 24 || size == 32 else {
    raise Size(want=32, got=size)
  }
  let kl = { hi: be64(key, 0), lo: be64(key, 8), }
  let kr = if size == 16 {
    { hi: 0UL, lo: 0UL, }
  } else if size == 24 {
    let tail = be64(key, 16)
    { hi: tail, lo: tail ^ 0xFFFFFFFFFFFFFFFFUL, }
  } else {
    { hi: be64(key, 16), lo: be64(key, 24), }
  }

  let mut d1 = kl.hi ^ kr.hi
  let mut d2 = kl.lo ^ kr.lo
  d2 = d2 ^ f(d1, sigma[0])
  d1 = d1 ^ f(d2, sigma[1])
  d1 = d1 ^ kl.hi
  d2 = d2 ^ kl.lo
  d2 = d2 ^ f(d1, sigma[2])
  d1 = d1 ^ f(d2, sigma[3])
  let ka = { hi: d1, lo: d2, }
  d1 = ka.hi ^ kr.hi
  d2 = ka.lo ^ kr.lo
  d2 = d2 ^ f(d1, sigma[4])
  d1 = d1 ^ f(d2, sigma[5])
  let kb = { hi: d1, lo: d2, }

  let (kw, k, ke) : (FixedArray[UInt64], FixedArray[UInt64], FixedArray[UInt64]) = if size ==
    16 {
    (
      [left(kl, 0), right(kl, 0), left(ka, 111), right(ka, 111)],
      [
        left(ka, 0),
        right(ka, 0), //
        left(kl, 15),
        right(kl, 15), //
        left(ka, 15),
        right(ka, 15), //
        left(kl, 45),
        right(kl, 45), //
        // The one real asymmetry in the 128-bit list: k10 is the right half of
        // KL rotated by 60, not of KA. RFC 3713 §2.2 says so and the test
        // vectors agree with it.
        left(ka, 45), //
        right(kl, 60), //
        left(ka, 60),
        right(ka, 60), //
        left(kl, 94),
        right(kl, 94), //
        left(ka, 94),
        right(ka, 94), //
        left(kl, 111),
        right(kl, 111),
      ],
      [left(ka, 30), right(ka, 30), left(kl, 77), right(kl, 77)],
    )
  } else {
    (
      [left(kl, 0), right(kl, 0), left(kb, 111), right(kb, 111)],
      [
        left(kb, 0),
        right(kb, 0), //
        left(kr, 15),
        right(kr, 15), //
        left(ka, 15),
        right(ka, 15), //
        left(kb, 30),
        right(kb, 30), //
        left(kl, 45),
        right(kl, 45), //
        left(ka, 45),
        right(ka, 45), //
        left(kr, 60),
        right(kr, 60), //
        left(kb, 60),
        right(kb, 60), //
        left(kl, 77),
        right(kl, 77), //
        left(kr, 94),
        right(kr, 94), //
        left(ka, 94),
        right(ka, 94), //
        left(kl, 111),
        right(kl, 111),
      ],
      [
        left(kr, 30),
        right(kr, 30), //
        left(kl, 60),
        right(kl, 60), //
        left(ka, 77),
        right(ka, 77),
      ],
    )
  }
  {
    kw,
    k,
    ke,
    // The same schedule read backwards (§2.3.3), which is the whole of
    // decryption. The four whitening words are swapped in pairs rather than
    // simply reversed, because reversing the network exchanges the roles of the
    // two halves and the pre- and post-whitening along with them.
    back_kw: [kw[2], kw[3], kw[0], kw[1]],
    back_k: backwards(k),
    back_ke: backwards(ke),
  }
}

///|
/// A copy of a subkey list in the opposite order, which is how decryption undoes
/// encryption.
fn backwards(keys : FixedArray[UInt64]) -> FixedArray[UInt64] {
  let n = keys.length()
  let out = FixedArray::make(n, 0UL)
  for i in 0..<n {
    out[i] = keys[n - 1 - i]
  }
  out
}

///|
/// The Feistel network of RFC 3713 §2.3, written once for both round counts and
/// both directions: a decryption is this same function over the reversed lists.
///
/// Eighteen rounds for a 128-bit key and twenty-four otherwise, with a FL/FLINV
/// layer after every six — the layer is skipped after the last group because
/// there is no following round for it to protect.
fn run(
  kw : FixedArray[UInt64],
  k : FixedArray[UInt64],
  ke : FixedArray[UInt64],
  input : BytesView,
) -> Bytes {
  let mut d1 = be64(input, 0) ^ kw[0]
  let mut d2 = be64(input, 8) ^ kw[1]
  let groups = k.length() / 6
  for g in 0..<groups {
    let at = g * 6
    d2 = d2 ^ f(d1, k[at])
    d1 = d1 ^ f(d2, k[at + 1])
    d2 = d2 ^ f(d1, k[at + 2])
    d1 = d1 ^ f(d2, k[at + 3])
    d2 = d2 ^ f(d1, k[at + 4])
    d1 = d1 ^ f(d2, k[at + 5])
    if g < groups - 1 {
      d1 = fl(d1, ke[2 * g])
      d2 = flinv(d2, ke[2 * g + 1])
    }
  }
  let out : Array[Byte] = []
  put64(out, d2 ^ kw[2])
  put64(out, d1 ^ kw[3])
  Bytes::from_array(out)
}

///|
/// Encrypt one 16-byte block.
pub fn Cipher::encrypt(self : Cipher, input : BytesView) -> Bytes {
  guard input.length() == block else {
    abort("camellia: a block is 16 bytes, not \{input.length()}")
  }
  run(self.kw, self.k, self.ke, input)
}

///|
/// Decrypt one 16-byte block.
pub fn Cipher::decrypt(self : Cipher, input : BytesView) -> Bytes {
  guard input.length() == block else {
    abort("camellia: a block is 16 bytes, not \{input.length()}")
  }
  run(self.back_kw, self.back_k, self.back_ke, input)
}

///|
/// The block length in bytes.
pub fn Cipher::block(self : Cipher) -> Int32 {
  ignore(self)
  block
}

///|
/// Overwrite a word schedule.
fn clear(keys : FixedArray[UInt64]) -> Unit {
  for i in 0..<keys.length() {
    keys[i] = 0UL
  }
}

///|
/// Overwrite both schedules.
///
/// The key is at most 256 bits but the schedule is up to twenty-four subkeys and
/// two whitening sets, and anyone holding them can decrypt everything the key
/// can without ever seeing the key. They are wiped for the same reason a key is.
pub fn Cipher::wipe(self : Cipher) -> Unit {
  clear(self.kw)
  clear(self.k)
  clear(self.ke)
  clear(self.back_kw)
  clear(self.back_k)
  clear(self.back_ke)
}

///|
pub impl @spec.Block for Cipher with fn block(self) {
  self.block()
}

///|
pub impl @spec.Block for Cipher with fn encrypt(self, input) {
  self.encrypt(input)
}

///|
pub impl @spec.Block for Cipher with fn decrypt(self, input) {
  self.decrypt(input)
}

///|
/// Encrypt every [`block`]-byte slice of `input` as an independent block, in
/// order.
pub impl @spec.Block for Cipher with fn encrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.encrypt(b))
}

///|
/// Decrypt every [`block`]-byte slice of `input` as an independent block, in
/// order.
pub impl @spec.Block for Cipher with fn decrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.decrypt(b))
}

///|
pub extend Cipher with @spec.Block::{decrypt_blocks, encrypt_blocks}
