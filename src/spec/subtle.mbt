// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A constant-time boolean represented as a single byte that is always either
/// `0` or `1`, manipulated exclusively through bitwise arithmetic to avoid
/// secret-dependent branches.
struct Choice {
  val : Byte
}

///|
/// Construct a `Choice` from `0` or `1` (normalizes any non-zero byte to `1`
/// without branching).
pub fn Choice::from_u8(v : Byte) -> Choice {
  let x = v.to_uint()
  let b = ((x | (0U - x)) >> 31).to_byte()
  { val: b, }
}

///|
/// Constant-time `false`.
pub fn Choice::false_() -> Choice {
  { val: 0, }
}

///|
/// Constant-time `true`.
pub fn Choice::true_() -> Choice {
  { val: 1, }
}

///|
/// Construct a `Choice` from a `Bool`.
pub fn Choice::from_bool(b : Bool) -> Choice {
  { val: if b { 1 } else { 0 }, }
}

///|
/// Unwrap the underlying byte (`0` or `1`).
pub fn Choice::to_u8(self : Choice) -> Byte {
  self.val
}

///|
/// Convert to `Bool` at the boundary after secret-dependent work is done.
pub fn Choice::to_bool(self : Choice) -> Bool {
  self.val != 0
}

///|
/// Bitwise all-ones mask when `self` is `1`, all-zeroes when `0`.
pub fn Choice::mask_u8(self : Choice) -> Byte {
  (0 - self.val.to_int()).to_byte()
}

///|
/// Bitwise all-ones 32-bit mask when `self` is `1`, all-zeroes when `0`.
pub fn Choice::mask_u32(self : Choice) -> UInt32 {
  0U - self.val.to_uint()
}

///|
/// Bitwise all-ones 64-bit mask when `self` is `1`, all-zeroes when `0`.
pub fn Choice::mask_u64(self : Choice) -> UInt64 {
  0UL - self.val.to_uint64()
}

///|
/// Constant-time logical AND.
pub fn Choice::bit_and(self : Choice, other : Choice) -> Choice {
  { val: self.val & other.val, }
}

///|
/// Constant-time logical OR.
pub fn Choice::bit_or(self : Choice, other : Choice) -> Choice {
  { val: self.val | other.val, }
}

///|
/// Constant-time logical XOR.
pub fn Choice::bit_xor(self : Choice, other : Choice) -> Choice {
  { val: self.val ^ other.val, }
}

///|
/// Constant-time logical NOT.
pub fn Choice::bit_not(self : Choice) -> Choice {
  { val: self.val ^ 1, }
}

///|
/// Constant-time equality returning `Choice`.
pub fn ct_eq(a : BytesView, b : BytesView) -> Choice {
  if a.length() != b.length() {
    return Choice::false_()
  }
  let mut diff = 0U
  for i in 0..<a.length() {
    diff = diff | (a[i].to_uint() ^ b[i].to_uint())
  }
  let nz = (diff | (0U - diff)) >> 31
  { val: (nz ^ 1U).to_byte(), }
}

///|
/// Constant-time 32-bit unsigned equality returning `Choice`.
pub fn ct_eq_u32(a : UInt32, b : UInt32) -> Choice {
  let diff = a ^ b
  let nz = (diff | (0U - diff)) >> 31
  { val: (nz ^ 1U).to_byte(), }
}

///|
/// Constant-time 64-bit unsigned equality returning `Choice`.
pub fn ct_eq_u64(a : UInt64, b : UInt64) -> Choice {
  let diff = a ^ b
  let nz = (diff | (0UL - diff)) >> 63
  { val: (nz ^ 1UL).to_byte(), }
}

///|
/// Constant-time unsigned less-than (`a < b`) for 32-bit values.
pub fn ct_lt_u32(a : UInt32, b : UInt32) -> Choice {
  let borrow = ((a ^ b) | ((a - b) ^ b)) ^ a
  { val: (borrow >> 31).to_byte(), }
}

///|
/// Constant-time unsigned less-than (`a < b`) for 64-bit values.
pub fn ct_lt_u64(a : UInt64, b : UInt64) -> Choice {
  let borrow = ((a ^ b) | ((a - b) ^ b)) ^ a
  { val: (borrow >> 63).to_byte(), }
}

///|
/// Constant-time select between two bytes: returns `b` if `c` is true, else `a`.
pub fn ct_select(c : Choice, a : Byte, b : Byte) -> Byte {
  let m = c.mask_u8()
  (a & (m ^ 0xFF)) | (b & m)
}

///|
/// Constant-time select between two 32-bit unsigned integers.
pub fn ct_select_u32(c : Choice, a : UInt32, b : UInt32) -> UInt32 {
  let m = c.mask_u32()
  a ^ (m & (a ^ b))
}

///|
/// Constant-time select between two 64-bit unsigned integers.
pub fn ct_select_u64(c : Choice, a : UInt64, b : UInt64) -> UInt64 {
  let m = c.mask_u64()
  a ^ (m & (a ^ b))
}

///|
/// Conditionally copy `src` into `dst` in constant time when `c` is true.
/// Aborts if `dst` and `src` have different lengths.
pub fn ct_cmov(c : Choice, dst : FixedArray[Byte], src : BytesView) -> Unit {
  guard dst.length() == src.length() else {
    abort("spec: ct_cmov length mismatch")
  }
  let m = c.mask_u8()
  for i in 0..<dst.length() {
    let x = dst[i] ^ src[i]
    dst[i] = dst[i] ^ (m & x)
  }
}
