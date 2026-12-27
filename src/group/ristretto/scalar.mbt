// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A scalar modulo the Ristretto255 prime group order `l`.
struct RistrettoScalar {
  val : BigInt
}

///|
fn mod_l(x : BigInt) -> BigInt {
  let r = x % group_l
  if r < 0N {
    r + group_l
  } else {
    r
  }
}

///|
pub fn RistrettoScalar::zero() -> RistrettoScalar {
  { val: 0N, }
}

///|
pub fn RistrettoScalar::one() -> RistrettoScalar {
  { val: 1N, }
}

///|
/// Decode a canonical 32-byte little-endian scalar strictly `< l`.
pub fn RistrettoScalar::decode(
  bytes : BytesView,
) -> RistrettoScalar raise @spec.Broken {
  guard bytes.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=bytes.length())
  }
  let v = le_to_big(bytes)
  guard v < group_l else { raise @spec.Broken::Weak }
  { val: v, }
}

///|
/// Reduce a 64-byte uniform little-endian integer modulo `l`.
pub fn RistrettoScalar::from_bytes_wide(bytes : BytesView) -> RistrettoScalar {
  { val: mod_l(le_to_big(bytes)), }
}

///|
pub fn RistrettoScalar::encode(self : RistrettoScalar) -> Bytes {
  big_to_le(self.val, 32)
}

///|
pub fn RistrettoScalar::add(
  self : RistrettoScalar,
  other : RistrettoScalar,
) -> RistrettoScalar {
  { val: mod_l(self.val + other.val), }
}

///|
pub fn RistrettoScalar::sub(
  self : RistrettoScalar,
  other : RistrettoScalar,
) -> RistrettoScalar {
  { val: mod_l(self.val - other.val), }
}

///|
pub fn RistrettoScalar::mul(
  self : RistrettoScalar,
  other : RistrettoScalar,
) -> RistrettoScalar {
  { val: mod_l(self.val * other.val), }
}

///|
pub fn RistrettoScalar::inv(
  self : RistrettoScalar,
) -> RistrettoScalar raise @spec.Broken {
  guard self.val != 0N else { raise @spec.Broken::Weak }
  { val: pow_mod(self.val, group_l - 2N, group_l), }
}

///|
pub fn RistrettoScalar::neg(self : RistrettoScalar) -> RistrettoScalar {
  { val: mod_l(0N - self.val), }
}

///|
pub fn RistrettoScalar::equal(
  self : RistrettoScalar,
  other : RistrettoScalar,
) -> Bool {
  self.val == other.val
}
