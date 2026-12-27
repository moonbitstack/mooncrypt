// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let secret_default_len : Int32 = 192

///|
let secret_min_len : Int32 = 136

///|
let midsize_max : Int32 = 240

///|
let stripe_len : Int32 = 64

///|
let secret_consume_rate : Int32 = 8

///|
let secret_lastacc_start : Int32 = 7

///|
let secret_mergeaccs_start : Int32 = 11

///|
let midsize_start_offset : Int32 = 3

///|
let midsize_last_offset : Int32 = 17

///|
let prime_mx1 : UInt64 = 0x1656_6791_9E37_79F9UL

///|
let prime_mx2 : UInt64 = 0x9FB2_1C65_1E98_DF25UL

///|
/// Default 192-byte secret defined by the XXH3 specification (v0.8.3).
let default_secret : Bytes = b"\xb8\xfe\x6c\x39\x23\xa4\x4b\xbe\x7c\x01\x81\x2c\xf7\x21\xad\x1c\xde\xd4\x6d\xe9\x83\x90\x97\xdb\x72\x40\xa4\xa4\xb7\xb3\x67\x1f\xcb\x79\xe6\x4e\xcc\xc0\xe5\x78\x82\x5a\xd0\x7d\xcc\xff\x72\x21\xb8\x08\x46\x74\xf7\x43\x24\x8e\xe0\x35\x90\xe6\x81\x3a\x26\x4c\x3c\x28\x52\xbb\x91\xc3\x00\xcb\x88\xd0\x65\x8b\x1b\x53\x2e\xa3\x71\x64\x48\x97\xa2\x0d\xf9\x4e\x38\x19\xef\x46\xa9\xde\xac\xd8\xa8\xfa\x76\x3f\xe3\x9c\x34\x3f\xf9\xdc\xbb\xc7\xc7\x0b\x4f\x1d\x8a\x51\xe0\x4b\xcd\xb4\x59\x31\xc8\x9f\x7e\xc9\xd9\x78\x73\x64\xea\xc5\xac\x83\x34\xd3\xeb\xc3\xc5\x81\xa0\xff\xfa\x13\x63\xeb\x17\x0d\xdd\x51\xb7\xf0\xda\x49\xd3\x16\x55\x26\x29\xd4\x68\x9e\x2b\x16\xbe\x58\x7d\x47\xa1\xfc\x8f\xf8\xb8\xd1\x7a\xd0\x31\xce\x45\xcb\x3a\x8f\x95\x16\x04\x28\xaf\xd7\xfb\xca\xbb\x4b\x40\x7e"

///|
fn swap32(x : UInt64) -> UInt64 {
  ((x & 0x0000_00FFUL) << 24) |
  ((x & 0x0000_FF00UL) << 8) |
  ((x & 0x00FF_0000UL) >> 8) |
  ((x & 0xFF00_0000UL) >> 24)
}

///|
fn swap64(x : UInt64) -> UInt64 {
  ((x & 0x0000_0000_0000_00FFUL) << 56) |
  ((x & 0x0000_0000_0000_FF00UL) << 40) |
  ((x & 0x0000_0000_00FF_0000UL) << 24) |
  ((x & 0x0000_0000_FF00_0000UL) << 8) |
  ((x & 0x0000_00FF_0000_0000UL) >> 8) |
  ((x & 0x0000_FF00_0000_0000UL) >> 24) |
  ((x & 0x00FF_0000_0000_0000UL) >> 40) |
  ((x & 0xFF00_0000_0000_0000UL) >> 56)
}

///|
fn read_le32_view(buf : BytesView, at : Int32) -> UInt64 {
  buf[at].to_uint().to_uint64() |
  (buf[at + 1].to_uint().to_uint64() << 8) |
  (buf[at + 2].to_uint().to_uint64() << 16) |
  (buf[at + 3].to_uint().to_uint64() << 24)
}

///|
fn read_le64_view(buf : BytesView, at : Int32) -> UInt64 {
  read_le32_view(buf, at) | (read_le32_view(buf, at + 4) << 32)
}

///|
fn read_le64_arr(buf : FixedArray[Byte], at : Int32) -> UInt64 {
  buf[at].to_uint().to_uint64() |
  (buf[at + 1].to_uint().to_uint64() << 8) |
  (buf[at + 2].to_uint().to_uint64() << 16) |
  (buf[at + 3].to_uint().to_uint64() << 24) |
  (buf[at + 4].to_uint().to_uint64() << 32) |
  (buf[at + 5].to_uint().to_uint64() << 40) |
  (buf[at + 6].to_uint().to_uint64() << 48) |
  (buf[at + 7].to_uint().to_uint64() << 56)
}

///|
fn write_le64_arr(buf : FixedArray[Byte], at : Int32, v : UInt64) -> Unit {
  for i in 0..<8 {
    buf[at + i] = ((v >> (i * 8)) & 0xFFUL).to_uint().to_byte()
  }
}

///|
fn write_be64_arr(buf : FixedArray[Byte], at : Int32, v : UInt64) -> Unit {
  for i in 0..<8 {
    buf[at + i] = ((v >> ((7 - i) * 8)) & 0xFFUL).to_uint().to_byte()
  }
}

///|
/// Exact 64×64 -> 128-bit unsigned multiply returning `(low64, high64)`.
fn mul128(lhs : UInt64, rhs : UInt64) -> (UInt64, UInt64) {
  let lo_lo = (lhs & low32) * (rhs & low32)
  let hi_lo = (lhs >> 32) * (rhs & low32)
  let lo_hi = (lhs & low32) * (rhs >> 32)
  let hi_hi = (lhs >> 32) * (rhs >> 32)
  let cross = (lo_lo >> 32) + (hi_lo & low32) + lo_hi
  let upper = (hi_lo >> 32) + (cross >> 32) + hi_hi
  let lower = (cross << 32) | (lo_lo & low32)
  (lower, upper)
}

///|
fn mul128_fold64(lhs : UInt64, rhs : UInt64) -> UInt64 {
  let (lo, hi) = mul128(lhs, rhs)
  lo ^ hi
}

///|
fn xxh64_avalanche(h : UInt64) -> UInt64 {
  let mut x = h ^ (h >> 33)
  x = x * prime64_2
  x = x ^ (x >> 29)
  x = x * prime64_3
  x ^ (x >> 32)
}

///|
fn xxh3_avalanche(h : UInt64) -> UInt64 {
  let mut x = h ^ (h >> 37)
  x = x * prime_mx1
  x ^ (x >> 32)
}

///|
fn rrmxmx(h : UInt64, len : UInt64) -> UInt64 {
  let mut x = h ^ (turn64(h, 49) ^ turn64(h, 24))
  x = x * prime_mx2
  x = x ^ ((x >> 35) + len)
  x = x * prime_mx2
  x ^ (x >> 28)
}

///|
