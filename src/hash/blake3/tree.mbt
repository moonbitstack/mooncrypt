// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLAKE3 Merkle tree hasher, XOF, and Bao slice authentication.

///|
/// A BLAKE3 computation in progress.
struct Hasher {
  key : FixedArray[UInt32]
  flags : UInt32
  mut part : Chunk
  stack : Array[FixedArray[UInt32]]
  mut xof_pos : Int32
}

///|
fn fresh(key : FixedArray[UInt32], flags : UInt32) -> Hasher {
  {
    key: first8(key),
    flags,
    part: Chunk::new(key, 0UL, flags),
    stack: [],
    xof_pos: 0,
  }
}

///|
/// A plain BLAKE3 hasher.
pub fn Hasher::new() -> Hasher {
  fresh(iv, 0U)
}

///|
/// A keyed hasher (MAC mode).
pub fn Hasher::keyed(key : BytesView) -> Hasher raise @spec.Broken {
  guard key.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=key.length())
  }
  let kw : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    kw[i] = word(as_array(key), i)
  }
  fresh(kw, keyed)
}

///|
/// Key derivation mode.
pub fn Hasher::derive_key(context : BytesView) -> Hasher {
  let ctx = run(context, 32, iv, derive_context)
  let kw : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    kw[i] = word(as_array(ctx), i)
  }
  fresh(kw, derive_material)
}

///|
fn Hasher::feed(self : Hasher, msg : BytesView) -> Unit {
  let mut at = 0
  while at < msg.length() {
    if self.part.filled() == 1024 {
      let cv = self.part.output().chaining_value()
      let total = self.part.counter + 1UL
      self.add(cv, total)
      self.part = Chunk::new(self.key, total, self.flags)
    }
    let room = 1024 - self.part.filled()
    let left = msg.length() - at
    let take = if room < left { room } else { left }
    self.part.write(msg[at:at + take])
    at += take
  }
}

///|
fn Hasher::add(self : Hasher, cv : FixedArray[UInt32], total : UInt64) -> Unit {
  let mut node = cv
  let mut n = total
  while (n & 1UL) == 0UL {
    guard self.stack.length() > 0 else {
      abort("blake3: a subtree with no left half")
    }
    let left = self.stack[self.stack.length() - 1]
    let _ = self.stack.pop()
    node = parent_cv(self.key, left, node, self.flags)
    n = n >> 1
  }
  self.stack.push(node)
}

///|
fn parent_cv(
  key : FixedArray[UInt32],
  left : FixedArray[UInt32],
  right : FixedArray[UInt32],
  flags : UInt32,
) -> FixedArray[UInt32] {
  let m : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<8 {
    m[i] = left[i]
    m[i + 8] = right[i]
  }
  first8(compress(key, m, 0UL, 64U, flags | parent))
}

///|
fn Hasher::root_output(self : Hasher) -> Output {
  let mut out = self.part.output()
  let mut i = self.stack.length()
  while i > 0 {
    i -= 1
    out = {
      cv: self.key,
      m: join(self.stack[i], out.chaining_value()),
      counter: 0UL,
      len: 64U,
      flags: self.flags | parent,
    }
  }
  out
}

///|
/// Read `len` bytes of output from everything written so far without disturbing
/// the absorb state.
pub fn Hasher::read(self : Hasher, len : Int32) -> Bytes {
  self.root_output().read(len)
}

///|
fn join(
  left : FixedArray[UInt32],
  right : FixedArray[UInt32],
) -> FixedArray[UInt32] {
  let m : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<8 {
    m[i] = left[i]
    m[i + 8] = right[i]
  }
  m
}

///|
pub extend Hasher with @spec.Hash::{block, finish, reset, size, write}

///|
pub impl @spec.Hash for Hasher with fn write(self : Hasher, msg : BytesView) -> Unit {
  self.feed(msg)
}

///|
pub impl @spec.Hash for Hasher with fn finish(self : Hasher) -> Bytes {
  self.read(32)
}

///|
pub impl @spec.Hash for Hasher with fn reset(self : Hasher) -> Unit {
  self.part = Chunk::new(self.key, 0UL, self.flags)
  while self.stack.length() > 0 {
    let _ = self.stack.pop()
  }
  self.xof_pos = 0
}

///|
pub impl @spec.Hash for Hasher with fn size(_self : Hasher) -> Int32 {
  32
}

///|
pub impl @spec.Hash for Hasher with fn block(_self : Hasher) -> Int32 {
  64
}

///|
pub impl @spec.Xof for Hasher with fn write(self : Hasher, msg : BytesView) -> Unit {
  self.feed(msg)
}

///|
pub impl @spec.Xof for Hasher with fn squeeze(self : Hasher, len : Int32) -> Bytes {
  let out = self.root_output().read_at(self.xof_pos, len)
  self.xof_pos += len
  out
}

///|
pub impl @spec.Xof for Hasher with fn reset(self : Hasher) -> Unit {
  self.part = Chunk::new(self.key, 0UL, self.flags)
  while self.stack.length() > 0 {
    let _ = self.stack.pop()
  }
  self.xof_pos = 0
}

///|
/// Hash one whole message, read to `len` bytes.
pub fn blake3(msg : BytesView, len~ : Int32 = 32) -> Bytes {
  let h = fresh(iv, 0U)
  h.feed(msg)
  h.read(len)
}

///|
/// Hash one whole message to 32 bytes.
pub fn hash(msg : BytesView) -> Bytes {
  blake3(msg)
}

///|
fn run(
  msg : BytesView,
  len : Int32,
  key : FixedArray[UInt32],
  flags : UInt32,
) -> Bytes {
  let h = fresh(key, flags)
  h.feed(msg)
  h.read(len)
}

///|
/// Keyed hash of one whole message, read to `len` bytes.
pub fn keyed_hash(
  key : BytesView,
  msg : BytesView,
  len~ : Int32 = 32,
) -> Bytes raise @spec.Broken {
  let h = Hasher::keyed(key)
  h.feed(msg)
  h.read(len)
}

///|
/// Derive `len` bytes of key material for `context` from `material`.
pub fn derive_key(
  context : BytesView,
  material : BytesView,
  len~ : Int32 = 32,
) -> Bytes {
  let h = Hasher::derive_key(context)
  h.feed(material)
  h.read(len)
}

///|
/// A Bao-style authenticated slice proof for a single 1024-byte chunk inside a
/// BLAKE3 Merkle tree.
pub(all) struct BaoSlice {
  /// Zero-based chunk index.
  chunk_index : Int32
  /// Total number of chunks in the message.
  chunk_count : Int32
  /// Raw chunk payload (at most 1024 bytes).
  data : Bytes
  /// Sibling chaining values along the path to the root (`32` bytes each),
  /// paired with whether the sibling sits on the left.
  proof : Array[(Bool, Bytes)]
}

///|
fn cv_to_bytes(cv : FixedArray[UInt32]) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<8 {
    for b in 0..<4 {
      out.push(((cv[i] >> (b * 8)) & 0xFFU).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
fn bytes_to_cv(b : BytesView) -> FixedArray[UInt32] {
  let arr = as_array(b)
  let out : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    out[i] = word(arr, i)
  }
  out
}

///|
fn chunk_cv_at(data : BytesView, counter : UInt64) -> FixedArray[UInt32] {
  let c = Chunk::new(iv, counter, 0U)
  c.write(data)
  c.output().chaining_value()
}

///|
/// Encode a Merkle inclusion proof for `chunk_index` of `msg`.
pub fn encode_bao_slice(
  msg : BytesView,
  chunk_index : Int32,
) -> BaoSlice raise @spec.Broken {
  let total = if msg.length() == 0 {
    1
  } else {
    (msg.length() + chunk - 1) / chunk
  }
  guard chunk_index >= 0 && chunk_index < total else {
    raise @spec.Broken::Weak
  }
  let level : Array[FixedArray[UInt32]] = []
  for i in 0..<total {
    let start = i * chunk
    let end = if start + chunk < msg.length() {
      start + chunk
    } else {
      msg.length()
    }
    level.push(chunk_cv_at(msg[start:end], i.to_uint64()))
  }
  let proof : Array[(Bool, Bytes)] = []
  let mut idx = chunk_index
  let mut cur = level
  while cur.length() > 1 {
    let next : Array[FixedArray[UInt32]] = []
    let mut i = 0
    while i < cur.length() {
      if i + 1 < cur.length() {
        if i == idx {
          proof.push((false, cv_to_bytes(cur[i + 1])))
        } else if i + 1 == idx {
          proof.push((true, cv_to_bytes(cur[i])))
        }
        next.push(parent_cv(iv, cur[i], cur[i + 1], 0U))
        i += 2
      } else {
        next.push(cur[i])
        i += 1
      }
    }
    idx = idx / 2
    cur = next
  }
  let start = chunk_index * chunk
  let end = if start + chunk < msg.length() {
    start + chunk
  } else {
    msg.length()
  }
  { chunk_index, chunk_count: total, data: msg[start:end].to_owned(), proof, }
}

///|
/// Verify a `BaoSlice` against an expected 32-byte BLAKE3 root digest.
pub fn verify_bao_slice(slice : BaoSlice, expected_root : BytesView) -> Bool {
  if expected_root.length() != 32 ||
    slice.chunk_index < 0 ||
    slice.chunk_index >= slice.chunk_count {
    return false
  }
  if slice.chunk_count == 1 {
    let c = Chunk::new(iv, 0UL, 0U)
    c.write(slice.data[:])
    return @spec.eq(c.output().read(32)[:], expected_root)
  }
  let mut node = chunk_cv_at(slice.data[:], slice.chunk_index.to_uint64())
  let n = slice.proof.length()
  if n == 0 {
    return false
  }
  for i in 0..<(n - 1) {
    let (is_left, sib_bytes) = slice.proof[i]
    if sib_bytes.length() != 32 {
      return false
    }
    let sib = bytes_to_cv(sib_bytes[:])
    node = if is_left {
      parent_cv(iv, sib, node, 0U)
    } else {
      parent_cv(iv, node, sib, 0U)
    }
  }
  let (is_left, last_sib_bytes) = slice.proof[n - 1]
  if last_sib_bytes.length() != 32 {
    return false
  }
  let last_sib = bytes_to_cv(last_sib_bytes[:])
  let m = if is_left { join(last_sib, node) } else { join(node, last_sib) }
  let root_out : Output = { cv: iv, m, counter: 0UL, len: 64U, flags: parent, }
  @spec.eq(root_out.read(32)[:], expected_root)
}
