// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which member of the SHA-2 family.
///
/// The six are one design at two word widths. `Sha512_224` and `Sha512_256` are
/// SHA-512 with a different initial vector and a truncated digest, which is why
/// they are not simply SHA-512 cut short — cutting SHA-512 short would leave the
/// discarded half recoverable in a length-extension.
#derive(Eq, Debug)
pub(all) enum Kind {
  Sha224
  Sha256
  Sha384
  Sha512
  Sha512_224
  Sha512_256
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The digest length in bytes.
pub fn Kind::size(self : Kind) -> Int32 {
  match self {
    Sha224 => 28
    Sha256 => 32
    Sha384 => 48
    Sha512 => 64
    Sha512_224 => 28
    Sha512_256 => 32
  }
}

///|
/// The compression block length in bytes.
pub fn Kind::block(self : Kind) -> Int32 {
  match self {
    Sha224 | Sha256 => 64
    _ => 128
  }
}

///|
/// A SHA-2 computation in progress.
struct Hasher {
  kind : Kind
  core : Core
}

///|
priv enum Core {
  Narrow(Narrow)
  Wide(Wide)
}

///|
priv struct Narrow {
  h : FixedArray[UInt32]
  buf : FixedArray[Byte]
  mut used : Int32
  mut n : UInt64
}

///|
/// A fresh hasher, SHA-256 unless another member is named.
pub fn Hasher::new(kind~ : Kind = Sha256) -> Hasher {
  let core = match kind {
    Sha224 | Sha256 =>
      Narrow({
        h: FixedArray::make(8, 0U),
        buf: FixedArray::make(64, b'\x00'),
        used: 0,
        n: 0,
      })
    _ =>
      Wide({
        h: FixedArray::make(8, 0UL),
        buf: FixedArray::make(128, b'\x00'),
        used: 0,
        lo: 0,
        hi: 0,
      })
  }
  let hasher = { kind, core, }
  hasher.reset()
  hasher
}

///|
/// Hash one whole message.
pub fn hash(msg : BytesView, kind~ : Kind = Sha256) -> Bytes {
  let h = Hasher::new(kind~)
  h.write(msg)
  h.finish()
}

///|
pub extend Hasher with @spec.Hash::{block, finish, reset, size, write}

///|
pub impl @spec.Hash for Hasher with fn write(self : Hasher, msg : BytesView) -> Unit {
  match self.core {
    Narrow(s) => narrow_write(s, msg)
    Wide(s) => wide_write(s, msg)
  }
}

///|
pub impl @spec.Hash for Hasher with fn finish(self : Hasher) -> Bytes {
  match self.core {
    Narrow(s) => narrow_finish(s, self.kind.size())
    Wide(s) => wide_finish(s, self.kind.size())
  }
}

///|
pub impl @spec.Hash for Hasher with fn reset(self : Hasher) -> Unit {
  match self.core {
    Narrow(s) => {
      let iv = if self.kind == Sha224 { iv224 } else { iv256 }
      for i in 0..<8 {
        s.h[i] = iv[i]
      }
      s.used = 0
      s.n = 0
    }
    Wide(s) => {
      let iv = match self.kind {
        Sha384 => iv384
        Sha512_224 => iv512_224
        Sha512_256 => iv512_256
        _ => iv512
      }
      for i in 0..<8 {
        s.h[i] = iv[i]
      }
      s.used = 0
      s.lo = 0
      s.hi = 0
    }
  }
}

///|
pub impl @spec.Hash for Hasher with fn size(self : Hasher) -> Int32 {
  self.kind.size()
}

///|
pub impl @spec.Hash for Hasher with fn block(self : Hasher) -> Int32 {
  self.kind.block()
}

// ---------------------------------------------------------------- 32-bit half

///|
/// The 64 round constants: FIPS 180-4 §4.2.2.
let k32 : FixedArray[UInt32] = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
  0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
  0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
  0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
  0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
  0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
]

///|
let iv256 : FixedArray[UInt32] = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
  0x5be0cd19,
]

///|
let iv224 : FixedArray[UInt32] = [
  0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
  0xbefa4fa4,
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn narrow_block(
  h : FixedArray[UInt32],
  data : FixedArray[Byte],
  off : Int32,
) -> Unit {
  let w : FixedArray[UInt32] = FixedArray::make(64, 0U)
  for i in 0..<16 {
    let j = off + i * 4
    w[i] = (data[j].to_int().reinterpret_as_uint() << 24) |
      (data[j + 1].to_int().reinterpret_as_uint() << 16) |
      (data[j + 2].to_int().reinterpret_as_uint() << 8) |
      data[j + 3].to_int().reinterpret_as_uint()
  }
  for i in 16..<64 {
    let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
    let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  }
  let mut a = h[0]
  let mut b = h[1]
  let mut c = h[2]
  let mut d = h[3]
  let mut e = h[4]
  let mut f = h[5]
  let mut g = h[6]
  let mut s = h[7]
  for i in 0..<64 {
    let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
    let ch = (e & f) ^ (e.lnot() & g)
    let t1 = s + s1 + ch + k32[i] + w[i]
    let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = s0 + maj
    s = g
    g = f
    f = e
    e = d + t1
    d = c
    c = b
    b = a
    a = t1 + t2
  }
  h[0] += a
  h[1] += b
  h[2] += c
  h[3] += d
  h[4] += e
  h[5] += f
  h[6] += g
  h[7] += s
}

///|
fn narrow_write(s : Narrow, msg : BytesView) -> Unit {
  s.n += msg.length().to_uint64()
  let mut at = 0
  while at < msg.length() {
    let room = 64 - s.used
    let left = msg.length() - at
    let take = if room < left { room } else { left }
    for i in 0..<take {
      s.buf[s.used + i] = msg[at + i]
    }
    s.used += take
    at += take
    if s.used == 64 {
      narrow_block(s.h, s.buf, 0)
      s.used = 0
    }
  }
}

///|
fn narrow_finish(s : Narrow, out : Int32) -> Bytes {
  let h : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    h[i] = s.h[i]
  }
  let pad : FixedArray[Byte] = FixedArray::make(128, b'\x00')
  for i in 0..<s.used {
    pad[i] = s.buf[i]
  }
  pad[s.used] = b'\x80'
  let total = if s.used < 56 { 64 } else { 128 }
  let bits = s.n * 8UL
  for i in 0..<8 {
    pad[total - 1 - i] = ((bits >> (i * 8)) & 0xFFUL).to_byte()
  }
  for off = 0; off < total; off = off + 64 {
    narrow_block(h, pad, off)
  }
  let digest : Array[Byte] = []
  for i in 0..<((out + 3) / 4) {
    for k = 3; k >= 0; k = k - 1 {
      digest.push(((h[i] >> (k * 8)) & 0xFFU).to_byte())
    }
  }
  Bytes::from_array(digest[0:out].to_owned())
}
