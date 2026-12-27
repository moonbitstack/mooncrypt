// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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

// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
