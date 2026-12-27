// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Keccak-f[1600] permutation and sponge state machine (FIPS 202).

///|
let rounds : FixedArray[UInt64] = [
  0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
  0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
  0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
  0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
  0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
  0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
]

///|
/// The rotation offset of lane `x + 5y` (FIPS 202 §3.2.2).
let rotations : FixedArray[Int32] = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18,
  2, 61, 56, 14,
]

///|
fn rotl(x : UInt64, n : Int32) -> UInt64 {
  if n == 0 {
    x
  } else {
    (x << n) | (x >> (64 - n))
  }
}

///|
/// Keccak-f[1600] (FIPS 202 §3.3).
fn permute(st : FixedArray[UInt64]) -> Unit {
  let c : FixedArray[UInt64] = FixedArray::make(5, 0UL)
  let b : FixedArray[UInt64] = FixedArray::make(25, 0UL)
  for round in 0..<24 {
    for x in 0..<5 {
      c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
    }
    for x in 0..<5 {
      let d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1)
      for y in 0..<5 {
        st[x + 5 * y] = st[x + 5 * y] ^ d
      }
    }
    for x in 0..<5 {
      for y in 0..<5 {
        let at = x + 5 * y
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[at], rotations[at])
      }
    }
    for y in 0..<5 {
      for x in 0..<5 {
        st[x + 5 * y] = b[x + 5 * y] ^
          (b[(x + 1) % 5 + 5 * y].lnot() & b[(x + 2) % 5 + 5 * y])
      }
    }
    st[0] = st[0] ^ rounds[round]
  }
}

///|
priv struct Sponge {
  st : FixedArray[UInt64]
  rate : Int32
  suffix : Byte
  mut at : Int32
  mut padded : Bool
}

///|
fn Sponge::new(rate : Int32, suffix : Byte) -> Sponge {
  { st: FixedArray::make(25, 0UL), rate, suffix, at: 0, padded: false, }
}

///|
fn Sponge::copy(self : Sponge) -> Sponge {
  let st : FixedArray[UInt64] = FixedArray::make(25, 0UL)
  for i in 0..<25 {
    st[i] = self.st[i]
  }
  {
    st,
    rate: self.rate,
    suffix: self.suffix,
    at: self.at,
    padded: self.padded,
  }
}

///|
fn Sponge::mix(self : Sponge, b : Byte) -> Unit {
  let shift = self.at % 8 * 8
  self.st[self.at / 8] = self.st[self.at / 8] ^
    (b.to_int().to_uint64() << shift)
}

///|
fn Sponge::absorb(self : Sponge, msg : BytesView) -> Unit {
  guard !self.padded else { abort("sha3: absorb after the message was closed") }
  for i in 0..<msg.length() {
    self.mix(msg[i])
    self.at += 1
    if self.at == self.rate {
      permute(self.st)
      self.at = 0
    }
  }
}

///|
fn Sponge::close(self : Sponge) -> Unit {
  if !self.padded {
    self.mix(self.suffix)
    self.st[(self.rate - 1) / 8] = self.st[(self.rate - 1) / 8] ^
      (0x80UL << ((self.rate - 1) % 8 * 8))
    self.at = self.rate
    self.padded = true
  }
}

///|
fn Sponge::squeeze(self : Sponge, n : Int32) -> Bytes {
  self.close()
  let out : Array[Byte] = []
  for _ in 0..<n {
    if self.at == self.rate {
      permute(self.st)
      self.at = 0
    }
    let lane = self.st[self.at / 8]
    let shift = self.at % 8 * 8
    out.push(((lane >> shift) & 0xFFUL).to_byte())
    self.at += 1
  }
  Bytes::from_array(out)
}
