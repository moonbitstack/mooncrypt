// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// NIST SP 800-232 `Ascon-Hash256` and `Ascon-XOF128`.

///|
let hash256_iv : UInt64 = 0x0000080100cc0002UL

///|
let xof128_iv : UInt64 = 0x0000080000cc0003UL

///|
priv struct Sponge {
  iv : UInt64
  s : FixedArray[UInt64]
  buf : FixedArray[Byte]
  mut used : Int32
  mut squeezed : Bool
  mut out_pos : Int32
}

///|
fn Sponge::new(iv : UInt64) -> Sponge {
  let s : FixedArray[UInt64] = [iv, 0UL, 0UL, 0UL, 0UL]
  permute(s, 12)
  {
    iv,
    s,
    buf: FixedArray::make(8, b'\x00'),
    used: 0,
    squeezed: false,
    out_pos: 8,
  }
}

///|
fn Sponge::copy(self : Sponge) -> Sponge {
  let s = FixedArray::makei(5, i => self.s[i])
  let buf = FixedArray::makei(8, i => self.buf[i])
  {
    iv: self.iv,
    s,
    buf,
    used: self.used,
    squeezed: self.squeezed,
    out_pos: self.out_pos,
  }
}

///|
fn Sponge::reset(self : Sponge) -> Unit {
  self.s[0] = self.iv
  for i in 1..<5 {
    self.s[i] = 0UL
  }
  permute(self.s, 12)
  for i in 0..<8 {
    self.buf[i] = b'\x00'
  }
  self.used = 0
  self.squeezed = false
  self.out_pos = 8
}

///|
fn Sponge::absorb(self : Sponge, data : BytesView) -> Unit {
  for i in 0..<data.length() {
    self.buf[self.used] = data[i]
    self.used += 1
    if self.used == 8 {
      self.s[0] = self.s[0] ^ load_le64(Bytes::from_array(self.buf[:])[:], 0)
      permute(self.s, 12)
      self.used = 0
    }
  }
}

///|
fn Sponge::squeeze(self : Sponge, len : Int32) -> Bytes {
  if !self.squeezed {
    let mut w = 0UL
    for i in 0..<self.used {
      w = w | (self.buf[i].to_uint64() << (i * 8))
    }
    w = w | (1UL << (self.used * 8))
    self.s[0] = self.s[0] ^ w
    permute(self.s, 12)
    self.squeezed = true
    self.out_pos = 0
  }
  let out : Array[Byte] = []
  for _ in 0..<len {
    if self.out_pos == 8 {
      permute(self.s, 12)
      self.out_pos = 0
    }
    out.push(((self.s[0] >> (self.out_pos * 8)) & 0xFFUL).to_byte())
    self.out_pos += 1
  }
  Bytes::from_array(out)
}

///|
/// NIST SP 800-232 `Ascon-Hash256` (32-byte digest).
struct AsconHash256 {
  sponge : Sponge
}

///|
pub fn AsconHash256::new() -> AsconHash256 {
  { sponge: Sponge::new(hash256_iv), }
}

///|
pub fn hash256(msg : BytesView) -> Bytes {
  let h = AsconHash256::new()
  h.sponge.absorb(msg)
  h.sponge.squeeze(32)
}

///|
pub impl @spec.Hash for AsconHash256 with fn write(
  self : AsconHash256,
  msg : BytesView,
) -> Unit {
  self.sponge.absorb(msg)
}

///|
pub impl @spec.Hash for AsconHash256 with fn finish(self : AsconHash256) -> Bytes {
  self.sponge.copy().squeeze(32)
}

///|
pub impl @spec.Hash for AsconHash256 with fn reset(self : AsconHash256) -> Unit {
  self.sponge.reset()
}

///|
pub impl @spec.Hash for AsconHash256 with fn size(_self : AsconHash256) -> Int32 {
  32
}

///|
pub impl @spec.Hash for AsconHash256 with fn block(_self : AsconHash256) -> Int32 {
  8
}

///|
/// NIST SP 800-232 `Ascon-XOF128` extendable-output function.
struct AsconXof128 {
  sponge : Sponge
}

///|
pub fn AsconXof128::new() -> AsconXof128 {
  { sponge: Sponge::new(xof128_iv), }
}

///|
pub fn xof128(msg : BytesView, len : Int32) -> Bytes {
  let x = AsconXof128::new()
  x.sponge.absorb(msg)
  x.sponge.squeeze(len)
}

///|
pub impl @spec.Xof for AsconXof128 with fn write(
  self : AsconXof128,
  msg : BytesView,
) -> Unit {
  self.sponge.absorb(msg)
}

///|
pub impl @spec.Xof for AsconXof128 with fn squeeze(
  self : AsconXof128,
  len : Int32,
) -> Bytes {
  self.sponge.squeeze(len)
}

///|
pub impl @spec.Xof for AsconXof128 with fn reset(self : AsconXof128) -> Unit {
  self.sponge.reset()
}
