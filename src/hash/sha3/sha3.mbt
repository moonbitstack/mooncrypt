// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which member of the Keccak family.
#derive(Eq, Debug)
pub(all) enum Kind {
  Sha3_224
  Sha3_256
  Sha3_384
  Sha3_512
  Shake128
  Shake256
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The digest length in bytes. SHAKE defaults to 32 or 64 bytes when used as `Hash`.
pub fn Kind::size(self : Kind) -> Int32 {
  match self {
    Sha3_224 => 28
    Sha3_256 => 32
    Sha3_384 => 48
    Sha3_512 => 64
    Shake128 => 32
    Shake256 => 64
  }
}

///|
/// The rate in bytes.
pub fn Kind::block(self : Kind) -> Int32 {
  match self {
    Sha3_224 => 144
    Sha3_256 => 136
    Sha3_384 => 104
    Sha3_512 => 72
    Shake128 => 168
    Shake256 => 136
  }
}

///|
fn Kind::suffix(self : Kind) -> Byte {
  match self {
    Shake128 | Shake256 => b'\x1f'
    _ => b'\x06'
  }
}

///|
/// A SHA-3 computation in progress.
struct Hasher {
  kind : Kind
  sponge : Sponge
}

///|
/// A fresh hasher, SHA3-256 unless another member is named.
pub fn Hasher::new(kind~ : Kind = Sha3_256) -> Hasher {
  { kind, sponge: Sponge::new(kind.block(), kind.suffix()), }
}

///|
/// Hash one whole message.
pub fn hash(msg : BytesView, kind~ : Kind = Sha3_256) -> Bytes {
  let h = Hasher::new(kind~)
  h.write(msg)
  h.finish()
}

///|
pub extend Hasher with @spec.Hash::{block, finish, reset, size, write}

///|
pub impl @spec.Hash for Hasher with fn write(self : Hasher, msg : BytesView) -> Unit {
  self.sponge.absorb(msg)
}

///|
pub impl @spec.Hash for Hasher with fn finish(self : Hasher) -> Bytes {
  self.sponge.copy().squeeze(self.kind.size())
}

///|
pub impl @spec.Hash for Hasher with fn reset(self : Hasher) -> Unit {
  for i in 0..<25 {
    self.sponge.st[i] = 0UL
  }
  self.sponge.at = 0
  self.sponge.padded = false
}

///|
pub impl @spec.Hash for Hasher with fn size(self : Hasher) -> Int32 {
  self.kind.size()
}

///|
pub impl @spec.Hash for Hasher with fn block(self : Hasher) -> Int32 {
  self.kind.block()
}

///|
/// An extendable-output function (SHAKE or cSHAKE).
struct Xof {
  prefix : Bytes
  sponge : Sponge
}

///|
fn cat(a : BytesView, b : BytesView) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<a.length() {
    out.push(a[i])
  }
  for i in 0..<b.length() {
    out.push(b[i])
  }
  Bytes::from_array(out)
}

///|
/// A SHAKE, or a cSHAKE when `name` or `custom` is non-empty (SP 800-185 §3.3).
pub fn Xof::new(
  kind~ : Kind = Shake128,
  name~ : BytesView = b""[:],
  custom~ : BytesView = b""[:],
) -> Xof {
  let plain = name.length() == 0 && custom.length() == 0
  let customization = if plain {
    b""
  } else {
    cat(encode_string(name), encode_string(custom))
  }
  let sponge = Sponge::new(
    kind.block(),
    if customization.length() == 0 {
      kind.suffix()
    } else {
      b'\x04'
    },
  )
  let prefix = if customization.length() == 0 {
    b""
  } else {
    bytepad(customization[:], kind.block())
  }
  sponge.absorb(prefix[:])
  { prefix, sponge, }
}

///|
/// Absorb more message.
pub fn Xof::absorb(self : Xof, msg : BytesView) -> Unit {
  self.sponge.absorb(msg)
}

///|
/// Read `len` bytes, continuing where the last read stopped.
pub fn Xof::squeeze(self : Xof, len : Int32) -> Bytes {
  self.sponge.squeeze(len)
}

///|
/// Start over, keeping the rate and the customisation.
pub fn Xof::reset(self : Xof) -> Unit {
  for i in 0..<25 {
    self.sponge.st[i] = 0UL
  }
  self.sponge.at = 0
  self.sponge.padded = false
  self.sponge.absorb(self.prefix[:])
}

///|
pub impl @spec.Xof for Xof with fn write(self : Xof, msg : BytesView) -> Unit {
  self.absorb(msg)
}

///|
pub impl @spec.Xof for Xof with fn squeeze(self : Xof, len : Int32) -> Bytes {
  self.squeeze(len)
}

///|
pub impl @spec.Xof for Xof with fn reset(self : Xof) -> Unit {
  self.reset()
}

///|
/// One whole message through SHAKE128.
pub fn shake128(msg : BytesView, len : Int32) -> Bytes {
  let x = Xof::new(kind=Shake128)
  x.absorb(msg)
  x.squeeze(len)
}

///|
/// One whole message through SHAKE256.
pub fn shake256(msg : BytesView, len : Int32) -> Bytes {
  let x = Xof::new(kind=Shake256)
  x.absorb(msg)
  x.squeeze(len)
}

///|
/// One whole message through cSHAKE128.
pub fn cshake128(
  msg : BytesView,
  len : Int32,
  custom~ : BytesView = b""[:],
  name~ : BytesView = b""[:],
) -> Bytes {
  let x = Xof::new(kind=Shake128, name~, custom~)
  x.absorb(msg)
  x.squeeze(len)
}

///|
/// One whole message through cSHAKE256.
pub fn cshake256(
  msg : BytesView,
  len : Int32,
  custom~ : BytesView = b""[:],
  name~ : BytesView = b""[:],
) -> Bytes {
  let x = Xof::new(kind=Shake256, name~, custom~)
  x.absorb(msg)
  x.squeeze(len)
}

///|
/// `left_encode(x)` (SP 800-185 §2.3.1).
pub fn left_encode(x : UInt64) -> Bytes {
  let mut n : Int32 = 1
  while x >> (n * 8) != 0UL && n < 8 {
    n += 1
  }
  let out : Array[Byte] = []
  out.push(n.to_byte())
  for i = n - 1; i >= 0; i = i - 1 {
    out.push(((x >> (i * 8)) & 0xFFUL).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// `right_encode(x)` (SP 800-185 §2.3.1).
pub fn right_encode(x : UInt64) -> Bytes {
  let mut n : Int32 = 1
  while x >> (n * 8) != 0UL && n < 8 {
    n += 1
  }
  let out : Array[Byte] = []
  for i = n - 1; i >= 0; i = i - 1 {
    out.push(((x >> (i * 8)) & 0xFFUL).to_byte())
  }
  out.push(n.to_byte())
  Bytes::from_array(out)
}

///|
/// `encode_string(s)` (SP 800-185 §2.3.2).
pub fn encode_string(s : BytesView) -> Bytes {
  cat(left_encode(s.length().to_uint64() * 8UL), s)
}

///|
/// `bytepad(x, w)` (SP 800-185 §2.3.3).
pub fn bytepad(x : BytesView, w : Int32) -> Bytes {
  let out : Array[Byte] = []
  let head = left_encode(w.to_uint64())
  for i in 0..<head.length() {
    out.push(head[i])
  }
  for i in 0..<x.length() {
    out.push(x[i])
  }
  while out.length() % w != 0 {
    out.push(b'\x00')
  }
  Bytes::from_array(out)
}
