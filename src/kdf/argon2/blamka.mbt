// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn blamka(a : UInt64, b : UInt64) -> UInt64 {
  let low = (a & 0xFFFF_FFFFUL) * (b & 0xFFFF_FFFFUL)
  a + b + (low << 1)
}

///|
/// Rotate right, which for these widths is what BLAKE2's sigma schedule uses.
fn rotr64(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
/// One BLAKE2b G function without a message word, on four words of `v`.
fn gb(
  v : FixedArray[UInt64],
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
) -> Unit {
  v[a] = blamka(v[a], v[b])
  v[d] = rotr64(v[d] ^ v[a], 32)
  v[c] = blamka(v[c], v[d])
  v[b] = rotr64(v[b] ^ v[c], 24)
  v[a] = blamka(v[a], v[b])
  v[d] = rotr64(v[d] ^ v[a], 16)
  v[c] = blamka(v[c], v[d])
  v[b] = rotr64(v[b] ^ v[c], 63)
}

///|
/// The permutation P applied to sixteen consecutive words starting at `base` —
/// the row pass over the 8×16 matrix a block is.
fn round_rows(v : FixedArray[UInt64], base : Int32) -> Unit {
  gb(v, base, base + 4, base + 8, base + 12)
  gb(v, base + 1, base + 5, base + 9, base + 13)
  gb(v, base + 2, base + 6, base + 10, base + 14)
  gb(v, base + 3, base + 7, base + 11, base + 15)
  gb(v, base, base + 5, base + 10, base + 15)
  gb(v, base + 1, base + 6, base + 11, base + 12)
  gb(v, base + 2, base + 7, base + 8, base + 13)
  gb(v, base + 3, base + 4, base + 9, base + 14)
}

///|
/// The word of the 8×16 matrix that position `p` of column `i` refers to. A
/// block read as eight rows of sixteen words, taken a pair of words at a time
/// down the rows, is the sixteen-word column the permutation runs over.
fn column_word(i : Int32, p : Int32) -> Int32 {
  2 * i + 16 * (p >> 1) + (p & 1)
}

///|
/// The permutation P applied to one column of the 8×16 matrix.
fn round_column(v : FixedArray[UInt64], i : Int32) -> Unit {
  gb(
    v,
    column_word(i, 0),
    column_word(i, 4),
    column_word(i, 8),
    column_word(i, 12),
  )
  gb(
    v,
    column_word(i, 1),
    column_word(i, 5),
    column_word(i, 9),
    column_word(i, 13),
  )
  gb(
    v,
    column_word(i, 2),
    column_word(i, 6),
    column_word(i, 10),
    column_word(i, 14),
  )
  gb(
    v,
    column_word(i, 3),
    column_word(i, 7),
    column_word(i, 11),
    column_word(i, 15),
  )
  gb(
    v,
    column_word(i, 0),
    column_word(i, 5),
    column_word(i, 10),
    column_word(i, 15),
  )
  gb(
    v,
    column_word(i, 1),
    column_word(i, 6),
    column_word(i, 11),
    column_word(i, 12),
  )
  gb(
    v,
    column_word(i, 2),
    column_word(i, 7),
    column_word(i, 8),
    column_word(i, 13),
  )
  gb(
    v,
    column_word(i, 3),
    column_word(i, 4),
    column_word(i, 9),
    column_word(i, 14),
  )
}

///|
/// The compression function G, RFC 9106 §3.5, written straight into the block
/// matrix.
///
/// `prev`, `reference` and `target` are block indices; `target` may be the same
/// block as `reference`, which happens when the data-independent addressing
/// hashes an address block into itself. That is safe because the two inputs are
/// read into scratch before anything is written.
///
/// `with_xor` is the version 19 rule: after the first pass a block is mixed
/// into what is already there instead of replacing it, so no information from
/// earlier passes is thrown away.
fn compress(
  mem : FixedArray[UInt64],
  prev : Int32,
  reference : Int32,
  target : Int32,
  with_xor : Bool,
  scratch : Scratch,
) -> Unit {
  let p = prev * words_per_block
  let r = reference * words_per_block
  let t = target * words_per_block
  let mixed = scratch.mixed
  let held = scratch.held
  for i in 0..<words_per_block {
    let x = mem[p + i] ^ mem[r + i]
    mixed[i] = x
    held[i] = if with_xor { x ^ mem[t + i] } else { x }
  }
  for row in 0..<8 {
    round_rows(mixed, row * 16)
  }
  for column in 0..<8 {
    round_column(mixed, column)
  }
  for i in 0..<words_per_block {
    mem[t + i] = mixed[i] ^ held[i]
  }
}

///|
/// Copy a 1024-byte block into the matrix as 128 little-endian words.
fn put_block(
  mem : FixedArray[UInt64],
  index : Int32,
  bytes : BytesView,
) -> Unit {
  let base = index * words_per_block
  for i in 0..<words_per_block {
    let mut w = 0UL
    for b in 0..<8 {
      w = w | (bytes[i * 8 + b].to_uint64() << (b * 8))
    }
    mem[base + i] = w
  }
}

///|
/// Read 128 words back out as the 1024 bytes H' wants.
fn words_to_bytes(words : FixedArray[UInt64]) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<words.length() {
    for b in 0..<8 {
      out.push(((words[i] >> (b * 8)) & 0xFFUL).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
/// Reset the block the data-independent addressing hashes: the six fields that
/// identify this segment, and a counter that climbs once per address block.
