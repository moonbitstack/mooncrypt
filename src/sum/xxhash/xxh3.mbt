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
fn mix16(
  input : BytesView,
  in_at : Int32,
  secret : BytesView,
  sec_at : Int32,
  seed : UInt64,
) -> UInt64 {
  let lo = read_le64_view(input, in_at)
  let hi = read_le64_view(input, in_at + 8)
  mul128_fold64(
    lo ^ (read_le64_view(secret, sec_at) + seed),
    hi ^ (read_le64_view(secret, sec_at + 8) - seed),
  )
}

///|
fn mix32(
  acc_lo : UInt64,
  acc_hi : UInt64,
  input : BytesView,
  in1 : Int32,
  in2 : Int32,
  secret : BytesView,
  sec_at : Int32,
  seed : UInt64,
) -> (UInt64, UInt64) {
  let mut lo = acc_lo + mix16(input, in1, secret, sec_at, seed)
  lo = lo ^ (read_le64_view(input, in2) + read_le64_view(input, in2 + 8))
  let mut hi = acc_hi + mix16(input, in2, secret, sec_at + 16, seed)
  hi = hi ^ (read_le64_view(input, in1) + read_le64_view(input, in1 + 8))
  (lo, hi)
}

///|
fn derive_secret(seed : UInt64) -> Bytes {
  let out = FixedArray::make(secret_default_len, b'\x00')
  let rounds = secret_default_len / 16
  let base = default_secret[:]
  for i in 0..<rounds {
    let at = i * 16
    write_le64_arr(out, at, read_le64_view(base, at) + seed)
    write_le64_arr(out, at + 8, read_le64_view(base, at + 8) - seed)
  }
  Bytes::from_array(out)
}

///|
fn copy_secret(secret : BytesView) -> Bytes raise @spec.Broken {
  if secret.length() < secret_min_len {
    raise @spec.Broken::Size(want=secret_min_len, got=secret.length())
  }
  secret.to_owned()
}

///|
fn init_accs(acc : FixedArray[UInt64]) -> Unit {
  acc[0] = prime32_3
  acc[1] = prime64_1
  acc[2] = prime64_2
  acc[3] = prime64_3
  acc[4] = prime64_4
  acc[5] = prime32_2
  acc[6] = prime64_5
  acc[7] = prime32_1
}

///|
fn accumulate_stripe(
  acc : FixedArray[UInt64],
  input : FixedArray[Byte],
  in_at : Int32,
  secret : BytesView,
  sec_at : Int32,
) -> Unit {
  for lane in 0..<8 {
    let val = read_le64_arr(input, in_at + lane * 8)
    let key = val ^ read_le64_view(secret, sec_at + lane * 8)
    acc[lane ^ 1] = acc[lane ^ 1] + val
    acc[lane] = acc[lane] + (key & low32) * (key >> 32)
  }
}

///|
fn scramble_acc(acc : FixedArray[UInt64], secret : BytesView) -> Unit {
  let sec_at = secret.length() - stripe_len
  for lane in 0..<8 {
    let key = read_le64_view(secret, sec_at + lane * 8)
    let x = acc[lane] ^ (acc[lane] >> 47) ^ key
    acc[lane] = x * prime32_1
  }
}

///|
fn merge_accs(
  acc : FixedArray[UInt64],
  secret : BytesView,
  sec_at : Int32,
  start : UInt64,
) -> UInt64 {
  let mut h = start
  for i in 0..<4 {
    h = h +
      mul128_fold64(
        acc[2 * i] ^ read_le64_view(secret, sec_at + i * 16),
        acc[2 * i + 1] ^ read_le64_view(secret, sec_at + i * 16 + 8),
      )
  }
  xxh3_avalanche(h)
}

///|
fn short_64(input : BytesView, secret : BytesView, seed : UInt64) -> UInt64 {
  let len = input.length()
  if len == 0 {
    return xxh64_avalanche(
      seed ^ (read_le64_view(secret, 56) ^ read_le64_view(secret, 64)),
    )
  }
  if len <= 3 {
    let c1 = input[0].to_uint().to_uint64()
    let c2 = input[len >> 1].to_uint().to_uint64()
    let c3 = input[len - 1].to_uint().to_uint64()
    let combined = (c1 << 16) |
      (c2 << 24) |
      c3 |
      (len.reinterpret_as_uint().to_uint64() << 8)
    let bitflip = (read_le32_view(secret, 0) ^ read_le32_view(secret, 4)) + seed
    return xxh64_avalanche(combined ^ bitflip)
  }
  if len <= 8 {
    let s = seed ^ (swap32(seed & low32) << 32)
    let in1 = read_le32_view(input, 0)
    let in2 = read_le32_view(input, len - 4)
    let bitflip = (read_le64_view(secret, 8) ^ read_le64_view(secret, 16)) - s
    let in64 = in2 + (in1 << 32)
    return rrmxmx(in64 ^ bitflip, len.to_uint64())
  }
  if len <= 16 {
    let bf1 = (read_le64_view(secret, 24) ^ read_le64_view(secret, 32)) + seed
    let bf2 = (read_le64_view(secret, 40) ^ read_le64_view(secret, 48)) - seed
    let lo = read_le64_view(input, 0) ^ bf1
    let hi = read_le64_view(input, len - 8) ^ bf2
    let acc = len.to_uint64() + swap64(lo) + hi + mul128_fold64(lo, hi)
    return xxh3_avalanche(acc)
  }
  if len <= 128 {
    let mut acc = len.to_uint64() * prime64_1
    let mut i = (len - 1) / 32
    while true {
      acc = acc + mix16(input, 16 * i, secret, 32 * i, seed)
      acc = acc + mix16(input, len - 16 * (i + 1), secret, 32 * i + 16, seed)
      if i == 0 {
        break
      }
      i = i - 1
    }
    return xxh3_avalanche(acc)
  }
  // 129..=240
  let mut acc = len.to_uint64() * prime64_1
  let rounds = len / 16
  for i in 0..<8 {
    acc = acc + mix16(input, 16 * i, secret, 16 * i, seed)
  }
  let mut acc_end = mix16(
    input,
    len - 16,
    secret,
    secret_min_len - midsize_last_offset,
    seed,
  )
  acc = xxh3_avalanche(acc)
  for i in 8..<rounds {
    acc_end = acc_end +
      mix16(input, 16 * i, secret, 16 * (i - 8) + midsize_start_offset, seed)
  }
  xxh3_avalanche(acc + acc_end)
}

///|
fn short_128(
  input : BytesView,
  secret : BytesView,
  seed : UInt64,
) -> (UInt64, UInt64) {
  let len = input.length()
  if len == 0 {
    let bfl = read_le64_view(secret, 64) ^ read_le64_view(secret, 72)
    let bfh = read_le64_view(secret, 80) ^ read_le64_view(secret, 88)
    return (xxh64_avalanche(seed ^ bfh), xxh64_avalanche(seed ^ bfl))
  }
  if len <= 3 {
    let c1 = input[0].to_uint().to_uint64()
    let c2 = input[len >> 1].to_uint().to_uint64()
    let c3 = input[len - 1].to_uint().to_uint64()
    let cl = (c1 << 16) |
      (c2 << 24) |
      c3 |
      (len.reinterpret_as_uint().to_uint64() << 8)
    let ch = turn32(swap32(cl), 13)
    let bfl = (read_le32_view(secret, 0) ^ read_le32_view(secret, 4)) + seed
    let bfh = (read_le32_view(secret, 8) ^ read_le32_view(secret, 12)) - seed
    return (xxh64_avalanche(ch ^ bfh), xxh64_avalanche(cl ^ bfl))
  }
  if len <= 8 {
    let s = seed ^ (swap32(seed & low32) << 32)
    let in_lo = read_le32_view(input, 0)
    let in_hi = read_le32_view(input, len - 4)
    let in64 = in_lo + (in_hi << 32)
    let bf = (read_le64_view(secret, 16) ^ read_le64_view(secret, 24)) + s
    let keyed = in64 ^ bf
    let (m_lo, m_hi0) = mul128(keyed, prime64_1 + (len.to_uint64() << 2))
    let m_hi = m_hi0 + (m_lo << 1)
    let mut lo = m_lo ^ (m_hi >> 3)
    lo = lo ^ (lo >> 35)
    lo = lo * prime_mx2
    lo = lo ^ (lo >> 28)
    let hi = xxh3_avalanche(m_hi)
    return (hi, lo)
  }
  if len <= 16 {
    let bfl = (read_le64_view(secret, 32) ^ read_le64_view(secret, 40)) - seed
    let bfh = (read_le64_view(secret, 48) ^ read_le64_view(secret, 56)) + seed
    let in_lo = read_le64_view(input, 0)
    let in_hi_raw = read_le64_view(input, len - 8)
    let (m_lo0, m_hi0) = mul128(in_lo ^ in_hi_raw ^ bfl, prime64_1)
    let m_lo1 = m_lo0 + ((len - 1).to_uint64() << 54)
    let in_hi = in_hi_raw ^ bfh
    let m_hi = m_hi0 +
      (in_hi & 0xFFFF_FFFF_0000_0000UL) +
      (in_hi & low32) * prime32_2
    let m_lo = m_lo1 ^ swap64(m_hi)
    let (h_lo, h_hi0) = mul128(m_lo, prime64_2)
    let h_hi = h_hi0 + m_hi * prime64_2
    return (xxh3_avalanche(h_hi), xxh3_avalanche(h_lo))
  }
  if len <= 128 {
    let mut lo = len.to_uint64() * prime64_1
    let mut hi = 0UL
    let mut i = (len - 1) / 32
    while true {
      let (nlo, nhi) = mix32(
        lo,
        hi,
        input,
        16 * i,
        len - 16 * (i + 1),
        secret,
        32 * i,
        seed,
      )
      lo = nlo
      hi = nhi
      if i == 0 {
        break
      }
      i = i - 1
    }
    let out_lo = xxh3_avalanche(lo + hi)
    let out_hi = 0UL -
      xxh3_avalanche(
        lo * prime64_1 + hi * prime64_4 + (len.to_uint64() - seed) * prime64_2,
      )
    return (out_hi, out_lo)
  }
  // 129..=240
  let mut lo = len.to_uint64() * prime64_1
  let mut hi = 0UL
  let mut i = 32
  while i < 160 {
    let (nlo, nhi) = mix32(lo, hi, input, i - 32, i - 16, secret, i - 32, seed)
    lo = nlo
    hi = nhi
    i = i + 32
  }
  lo = xxh3_avalanche(lo)
  hi = xxh3_avalanche(hi)
  i = 160
  while i <= len {
    let (nlo, nhi) = mix32(
      lo,
      hi,
      input,
      i - 32,
      i - 16,
      secret,
      midsize_start_offset + i - 160,
      seed,
    )
    lo = nlo
    hi = nhi
    i = i + 32
  }
  let (nlo, nhi) = mix32(
    lo,
    hi,
    input,
    len - 16,
    len - 32,
    secret,
    secret_min_len - midsize_last_offset - 16,
    0UL - seed,
  )
  lo = nlo
  hi = nhi
  let out_lo = xxh3_avalanche(lo + hi)
  let out_hi = 0UL -
    xxh3_avalanche(
      lo * prime64_1 + hi * prime64_4 + (len.to_uint64() - seed) * prime64_2,
    )
  (out_hi, out_lo)
}

///|
priv struct Xxh3State {
  acc : FixedArray[UInt64]
  buf : FixedArray[Byte]
  secret : Bytes
  seed : UInt64
  custom : Bool
  mut held : Int32
  mut total : UInt64
  mut long_mode : Bool
  mut stripes_done : Int32
  stripes_per_block : Int32
}

///|
fn Xxh3State::new(seed : UInt64, secret : Bytes, custom : Bool) -> Xxh3State {
  let acc = FixedArray::make(8, 0UL)
  init_accs(acc)
  let stripes_per_block = (secret.length() - stripe_len) / secret_consume_rate
  {
    acc,
    buf: FixedArray::make(256, b'\x00'),
    secret,
    seed,
    custom,
    held: 0,
    total: 0UL,
    long_mode: false,
    stripes_done: 0,
    stripes_per_block,
  }
}

///|
fn Xxh3State::restart(self : Xxh3State) -> Unit {
  init_accs(self.acc)
  self.held = 0
  self.total = 0UL
  self.long_mode = false
  self.stripes_done = 0
}

///|
fn Xxh3State::consume_buffered_stripes(self : Xxh3State) -> Unit {
  let sec = self.secret[:]
  let mut off = 0
  while self.held - off >= stripe_len * 2 {
    accumulate_stripe(
      self.acc,
      self.buf,
      off,
      sec,
      self.stripes_done * secret_consume_rate,
    )
    self.stripes_done = self.stripes_done + 1
    if self.stripes_done == self.stripes_per_block {
      scramble_acc(self.acc, sec)
      self.stripes_done = 0
    }
    off = off + stripe_len
  }
  if off > 0 {
    let rem = self.held - off
    for i in 0..<rem {
      self.buf[i] = self.buf[off + i]
    }
    self.held = rem
  }
}

///|
fn Xxh3State::update(self : Xxh3State, data : BytesView) -> Unit {
  let len = data.length()
  if len == 0 {
    return
  }
  self.total = self.total + len.to_uint64()
  let mut at = 0
  while at < len {
    let room = 256 - self.held
    let left = len - at
    let take = if left < room { left } else { room }
    for i in 0..<take {
      self.buf[self.held + i] = data[at + i]
    }
    self.held = self.held + take
    at = at + take
    if !self.long_mode && self.total > midsize_max.to_uint64() {
      self.long_mode = true
    }
    if self.long_mode && self.held == 256 {
      self.consume_buffered_stripes()
    }
  }
  if self.long_mode && self.held > stripe_len {
    self.consume_buffered_stripes()
  }
}

///|
fn Xxh3State::final_accs(self : Xxh3State) -> FixedArray[UInt64] {
  let acc = FixedArray::make(8, 0UL)
  for i in 0..<8 {
    acc[i] = self.acc[i]
  }
  let sec = self.secret[:]
  let mut off = 0
  let mut stripes = self.stripes_done
  while self.held - off > stripe_len {
    accumulate_stripe(acc, self.buf, off, sec, stripes * secret_consume_rate)
    stripes = stripes + 1
    if stripes == self.stripes_per_block {
      scramble_acc(acc, sec)
      stripes = 0
    }
    off = off + stripe_len
  }
  let last_at = self.held - stripe_len
  let last_sec_at = sec.length() - stripe_len - secret_lastacc_start
  accumulate_stripe(acc, self.buf, last_at, sec, last_sec_at)
  acc
}

///|
/// Streaming XXH3-64 hasher implementing `@spec.Hash` with 8-byte big-endian output.
struct Xxh3 {
  state : Xxh3State
}

///|
/// Start an XXH3-64 hasher using `seed` (defaults to `0`).
pub fn Xxh3::new(seed~ : UInt64 = 0UL) -> Xxh3 {
  let sec = if seed == 0UL { default_secret } else { derive_secret(seed) }
  { state: Xxh3State::new(seed, sec, false), }
}

///|
/// Start an XXH3-64 hasher using a custom secret of at least 136 bytes.
pub fn Xxh3::with_secret(secret : BytesView) -> Xxh3 raise @spec.Broken {
  let sec = copy_secret(secret)
  { state: Xxh3State::new(0UL, sec, true), }
}

///|
/// Feed additional bytes into the XXH3-64 state.
pub fn Xxh3::update(self : Xxh3, data : BytesView) -> Unit {
  self.state.update(data)
}

///|
/// Compute the 64-bit XXH3 digest without mutating buffered state.
pub fn Xxh3::value(self : Xxh3) -> UInt64 {
  let s = self.state
  if !s.long_mode {
    let sec = if s.custom { s.secret[:] } else { default_secret[:] }
    let view = Bytes::from_array(s.buf)[0:s.held]
    return short_64(view, sec, s.seed)
  }
  let acc = s.final_accs()
  merge_accs(acc, s.secret[:], secret_mergeaccs_start, s.total * prime64_1)
}

///|
pub extend Xxh3 with @spec.Hash::{write, finish, reset, size, block}

///|
pub impl @spec.Hash for Xxh3 with fn write(self, data) {
  self.update(data)
}

///|
pub impl @spec.Hash for Xxh3 with fn finish(self) {
  let out = FixedArray::make(8, b'\x00')
  write_be64_arr(out, 0, self.value())
  Bytes::from_array(out)
}

///|
pub impl @spec.Hash for Xxh3 with fn reset(self) {
  self.state.restart()
}

///|
pub impl @spec.Hash for Xxh3 with fn size(_self) {
  8
}

///|
pub impl @spec.Hash for Xxh3 with fn block(_self) {
  stripe_len
}

///|
/// Streaming XXH3-128 hasher implementing `@spec.Hash` with 16-byte big-endian output.
struct Xxh128 {
  state : Xxh3State
}

///|
/// Start an XXH3-128 hasher using `seed` (defaults to `0`).
pub fn Xxh128::new(seed~ : UInt64 = 0UL) -> Xxh128 {
  let sec = if seed == 0UL { default_secret } else { derive_secret(seed) }
  { state: Xxh3State::new(seed, sec, false), }
}

///|
/// Start an XXH3-128 hasher using a custom secret of at least 136 bytes.
pub fn Xxh128::with_secret(secret : BytesView) -> Xxh128 raise @spec.Broken {
  let sec = copy_secret(secret)
  { state: Xxh3State::new(0UL, sec, true), }
}

///|
/// Feed additional bytes into the XXH3-128 state.
pub fn Xxh128::update(self : Xxh128, data : BytesView) -> Unit {
  self.state.update(data)
}

///|
/// Compute the 128-bit XXH3 digest as `(high, low)` without mutating state.
pub fn Xxh128::value(self : Xxh128) -> (UInt64, UInt64) {
  let s = self.state
  if !s.long_mode {
    let sec = if s.custom { s.secret[:] } else { default_secret[:] }
    let view = Bytes::from_array(s.buf)[0:s.held]
    return short_128(view, sec, s.seed)
  }
  let acc = s.final_accs()
  let sec = s.secret[:]
  let lo = merge_accs(acc, sec, secret_mergeaccs_start, s.total * prime64_1)
  let hi = merge_accs(
    acc,
    sec,
    sec.length() - stripe_len - secret_mergeaccs_start,
    0UL - s.total * prime64_2 - 1UL,
  )
  (hi, lo)
}

///|
pub extend Xxh128 with @spec.Hash::{write, finish, reset, size, block}

///|
pub impl @spec.Hash for Xxh128 with fn write(self, data) {
  self.update(data)
}

///|
pub impl @spec.Hash for Xxh128 with fn finish(self) {
  let (hi, lo) = self.value()
  let out = FixedArray::make(16, b'\x00')
  write_be64_arr(out, 0, hi)
  write_be64_arr(out, 8, lo)
  Bytes::from_array(out)
}

///|
pub impl @spec.Hash for Xxh128 with fn reset(self) {
  self.state.restart()
}

///|
pub impl @spec.Hash for Xxh128 with fn size(_self) {
  16
}

///|
pub impl @spec.Hash for Xxh128 with fn block(_self) {
  stripe_len
}

///|
/// One-shot XXH3-64 hash of `data` with optional `seed`.
pub fn xxh3(data : BytesView, seed~ : UInt64 = 0UL) -> UInt64 {
  let h = Xxh3::new(seed~)
  h.update(data)
  h.value()
}

///|
/// One-shot XXH3-64 hash of `data` using a custom secret of at least 136 bytes.
pub fn xxh3_secret(
  data : BytesView,
  secret : BytesView,
) -> UInt64 raise @spec.Broken {
  let h = Xxh3::with_secret(secret)
  h.update(data)
  h.value()
}

///|
/// One-shot XXH3-128 hash of `data` returning `(high, low)` with optional `seed`.
pub fn xxh128(data : BytesView, seed~ : UInt64 = 0UL) -> (UInt64, UInt64) {
  let h = Xxh128::new(seed~)
  h.update(data)
  h.value()
}

///|
/// One-shot XXH3-128 hash of `data` returning `(high, low)` with a custom secret.
pub fn xxh128_secret(
  data : BytesView,
  secret : BytesView,
) -> (UInt64, UInt64) raise @spec.Broken {
  let h = Xxh128::with_secret(secret)
  h.update(data)
  h.value()
}
