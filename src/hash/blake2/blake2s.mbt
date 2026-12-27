// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// 32-bit BLAKE2s compression and buffering (RFC 7693).

///|
let iv32 : FixedArray[UInt32] = [
  0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU, 0x510E527FU, 0x9B05688CU, 0x1F83D9ABU,
  0x5BE0CD19U,
]

///|
priv struct Narrow {
  h : FixedArray[UInt32]
  buf : FixedArray[Byte]
  mut used : Int32
  mut t : UInt64
}

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn read32(buf : FixedArray[Byte], off : Int32) -> UInt32 {
  let mut v = 0U
  for b in 0..<4 {
    v = v | (buf[off + b].to_int().reinterpret_as_uint() << (b * 8))
  }
  v
}

///|
fn g32(
  v : FixedArray[UInt32],
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
  x : UInt32,
  y : UInt32,
) -> Unit {
  v[a] = v[a] + v[b] + x
  v[d] = rotr32(v[d] ^ v[a], 16)
  v[c] = v[c] + v[d]
  v[b] = rotr32(v[b] ^ v[c], 12)
  v[a] = v[a] + v[b] + y
  v[d] = rotr32(v[d] ^ v[a], 8)
  v[c] = v[c] + v[d]
  v[b] = rotr32(v[b] ^ v[c], 7)
}

///|
fn compress32(
  h : FixedArray[UInt32],
  block : FixedArray[Byte],
  t : UInt64,
  last : Bool,
) -> Unit {
  let m : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<16 {
    m[i] = read32(block, i * 4)
  }
  let v : FixedArray[UInt32] = FixedArray::make(16, 0U)
  for i in 0..<8 {
    v[i] = h[i]
    v[i + 8] = iv32[i]
  }
  v[12] = v[12] ^ (t & 0xFFFFFFFFUL).to_uint()
  v[13] = v[13] ^ (t >> 32).to_uint()
  if last {
    v[14] = v[14].lnot()
  }
  for round in 0..<10 {
    let s = sigma[round]
    g32(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
    g32(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
    g32(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
    g32(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
    g32(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
    g32(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
    g32(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
    g32(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
  }
  for i in 0..<8 {
    h[i] = h[i] ^ v[i] ^ v[i + 8]
  }
}

///|
fn le_bytes32(words : FixedArray[UInt32], n : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<((n + 3) / 4) {
    for b in 0..<4 {
      out.push(((words[i] >> (b * 8)) & 0xFFU).to_byte())
    }
  }
  Bytes::from_array(out[0:n].to_owned())
}

///|
fn build_narrow(
  kk : UInt64,
  nn : UInt64,
  key : BytesView,
  salt : BytesView,
  person : BytesView,
) -> Core {
  let h : FixedArray[UInt32] = FixedArray::make(8, 0U)
  for i in 0..<8 {
    h[i] = iv32[i]
  }
  h[0] = h[0] ^ (0x01010000U ^ (kk.to_uint() << 8) ^ nn.to_uint())
  let s = padded(salt, 8)
  h[4] = h[4] ^ read32(s, 0)
  h[5] = h[5] ^ read32(s, 4)
  let p = padded(person, 8)
  h[6] = h[6] ^ read32(p, 0)
  h[7] = h[7] ^ read32(p, 4)
  let buf : FixedArray[Byte] = FixedArray::make(64, b'\x00')
  for i in 0..<key.length() {
    buf[i] = key[i]
  }
  Narrow({ h, buf, used: if key.length() > 0 { 64 } else { 0 }, t: 0, })
}

///|
fn narrow_write(s : Narrow, msg : BytesView) -> Unit {
  let mut at = 0
  while at < msg.length() {
    if s.used == 64 {
      s.t += 64UL
      compress32(s.h, s.buf, s.t, false)
      s.used = 0
    }
    let room = 64 - s.used
    let left = msg.length() - at
    let take = if room < left { room } else { left }
    for i in 0..<take {
      s.buf[s.used + i] = msg[at + i]
    }
    s.used += take
    at += take
  }
}
