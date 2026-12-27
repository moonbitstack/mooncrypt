// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLAKE3 compression function, constants, and core types.

///|
let iv : FixedArray[UInt32] = [
  0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU, 0x510E527FU, 0x9B05688CU, 0x1F83D9ABU,
  0x5BE0CD19U,
]

///|
let permutation : FixedArray[Int32] = [
  2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
]

///|
let chunk_start : UInt32 = 1

///|
let chunk_end : UInt32 = 2

///|
let parent : UInt32 = 4

///|
let root : UInt32 = 8

///|
let keyed : UInt32 = 16

///|
let derive_context : UInt32 = 32

///|
let derive_material : UInt32 = 64

///|
/// The digest length in bytes, which is what [`@spec.Hash`] reports.
pub let size : Int32 = 32

///|
/// The block length in bytes.
pub let block : Int32 = 64

///|
/// The chunk length in bytes — the unit the tree is built from.
pub let chunk : Int32 = 1024

///|
fn rotr(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn g(
  s : FixedArray[UInt32],
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
  x : UInt32,
  y : UInt32,
) -> Unit {
  s[a] = s[a] + s[b] + x
  s[d] = rotr(s[d] ^ s[a], 16)
  s[c] = s[c] + s[d]
  s[b] = rotr(s[b] ^ s[c], 12)
  s[a] = s[a] + s[b] + y
  s[d] = rotr(s[d] ^ s[a], 8)
  s[c] = s[c] + s[d]
  s[b] = rotr(s[b] ^ s[c], 7)
}

///|
fn round(s : FixedArray[UInt32], m : FixedArray[UInt32]) -> Unit {
  g(s, 0, 4, 8, 12, m[0], m[1])
  g(s, 1, 5, 9, 13, m[2], m[3])
  g(s, 2, 6, 10, 14, m[4], m[5])
  g(s, 3, 7, 11, 15, m[6], m[7])
  g(s, 0, 5, 10, 15, m[8], m[9])
  g(s, 1, 6, 11, 12, m[10], m[11])
  g(s, 2, 7, 8, 13, m[12], m[13])
  g(s, 3, 4, 9, 14, m[14], m[15])
}

///|
fn as_array(v : BytesView) -> FixedArray[Byte] {
  let out : FixedArray[Byte] = FixedArray::make(v.length(), b'\x00')
  for i in 0..<v.length() {
    out[i] = v[i]
  }
  out
}

///|
fn word(s : FixedArray[Byte], i : Int32) -> UInt32 {
  let mut v = 0U
  for b in 0..<4 {
    v = v | (s[i * 4 + b].to_int().reinterpret_as_uint() << (b * 8))
  }
  v
}

///|
fn words(buf : FixedArray[Byte]) -> FixedArray[UInt32] {
  let out : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<16 {
    out[i] = word(buf, i)
  }
  out
}

///|
fn words_dup(m : FixedArray[UInt32]) -> FixedArray[UInt32] {
  let out : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<16 {
    out[i] = m[i]
  }
  out
}

///|
fn first8(s : FixedArray[UInt32]) -> FixedArray[UInt32] {
  let out : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    out[i] = s[i]
  }
  out
}

///|
fn compress(
  cv : FixedArray[UInt32],
  m : FixedArray[UInt32],
  counter : UInt64,
  len : UInt32,
  flags : UInt32,
) -> FixedArray[UInt32] {
  let s : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<8 {
    s[i] = cv[i]
  }
  for i in 0..<4 {
    s[i + 8] = iv[i]
  }
  s[12] = counter.to_uint()
  s[13] = (counter >> 32).to_uint()
  s[14] = len
  s[15] = flags
  let blk = words_dup(m)
  for _ in 0..<7 {
    round(s, blk)
    let next = words_dup(blk)
    for i in 0..<16 {
      blk[i] = next[permutation[i]]
    }
  }
  for i in 0..<8 {
    s[i] = s[i] ^ s[i + 8]
    s[i + 8] = s[i + 8] ^ cv[i]
  }
  s
}

///|
priv struct Output {
  cv : FixedArray[UInt32]
  m : FixedArray[UInt32]
  counter : UInt64
  len : UInt32
  flags : UInt32
}

///|
fn Output::chaining_value(self : Output) -> FixedArray[UInt32] {
  first8(compress(self.cv, self.m, self.counter, self.len, self.flags))
}

///|
fn Output::read_at(self : Output, start : Int32, len : Int32) -> Bytes {
  let out : Array[Byte] = []
  let mut counter = (start / 64).to_uint64()
  let mut skip = start % 64
  while out.length() < len {
    let s = compress(self.cv, self.m, counter, self.len, self.flags | root)
    for i in 0..<16 {
      for b in 0..<4 {
        if skip > 0 {
          skip -= 1
        } else if out.length() < len {
          out.push(((s[i] >> (b * 8)) & 0xFFU).to_byte())
        }
      }
    }
    counter += 1
  }
  Bytes::from_array(out)
}

///|
fn Output::read(self : Output, len : Int32) -> Bytes {
  self.read_at(0, len)
}

///|
priv struct Chunk {
  mut cv : FixedArray[UInt32]
  counter : UInt64
  buf : FixedArray[Byte]
  mut len : Int32
  mut blocks : Int32
  flags : UInt32
}

///|
fn Chunk::new(
  cv : FixedArray[UInt32],
  counter : UInt64,
  flags : UInt32,
) -> Chunk {
  {
    cv: first8(cv),
    counter,
    buf: FixedArray::make(64, b'\x00'),
    len: 0,
    blocks: 0,
    flags,
  }
}

///|
fn Chunk::filled(self : Chunk) -> Int32 {
  self.blocks * 64 + self.len
}

///|
fn Chunk::start_flag(self : Chunk) -> UInt32 {
  if self.blocks == 0 {
    chunk_start
  } else {
    0
  }
}

///|
fn Chunk::write(self : Chunk, msg : BytesView) -> Unit {
  let mut at = 0
  while at < msg.length() {
    if self.len == 64 {
      let block_words = words(self.buf)
      self.cv = first8(
        compress(
          self.cv,
          block_words,
          self.counter,
          64U,
          self.flags | self.start_flag(),
        ),
      )
      self.blocks += 1
      for i in 0..<64 {
        self.buf[i] = b'\x00'
      }
      self.len = 0
    }
    let room = 64 - self.len
    let left = msg.length() - at
    let take = if room < left { room } else { left }
    for i in 0..<take {
      self.buf[self.len + i] = msg[at + i]
    }
    self.len += take
    at += take
  }
}

///|
fn Chunk::output(self : Chunk) -> Output {
  {
    cv: self.cv,
    m: words(self.buf),
    counter: self.counter,
    len: self.len.reinterpret_as_uint(),
    flags: self.flags | self.start_flag() | chunk_end,
  }
}
