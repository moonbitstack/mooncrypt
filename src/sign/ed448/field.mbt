// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let p : BigInt = (1N << 448) - (1N << 224) - 1N

///|
/// The curve coefficient `d = -39081`.
///
/// Positive here, unlike Ed25519's quotient, and the curve is untwisted — `a =
/// 1` — so `d` appears in the addition law without a companion `a`.
let d : BigInt = p - 39081N

///|
/// `L`, the order of the base point's subgroup.
let l : BigInt = @big.hex(
  "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3",
)

///|
/// A point in projective coordinates: `x = X/Z`, `y = Y/Z`.
///
/// Projective rather than affine because every addition in affine coordinates
/// needs an inversion, and an inversion is a full modular exponentiation. The
/// neutral element is `(0, Z, Z)` — no special case, because the addition law is
/// complete.
priv struct Point {
  x : BigInt
  y : BigInt
  z : BigInt
}

///|
/// The base point of edwards448, in the decimal the RFC states it and converted
/// to hex.
let base : Point = {
  x: @big.hex(
    "4F1970C66BED0DED221D15A622BF36DA9E146570470F1767EA6DE324A3D3A46412AE1AF72AB66511433B80E18B00938E2626A82BC70CC05E",
  ),
  y: @big.hex(
    "693F46716EB6BC248876203756C9C7624BEA73736CA3984087789C1E05A0C2D73AD3FF1CE67C39C4FDBD132C4ED7C8AD9808795BF230FA14",
  ),
  z: 1N,
}

///|
fn mod_p(a : BigInt) -> BigInt {
  let m = a % p
  if m < (0 : BigInt) {
    m + p
  } else {
    m
  }
}

///|
fn mod_l(a : BigInt) -> BigInt {
  let m = a % l
  if m < (0 : BigInt) {
    m + l
  } else {
    m
  }
}

///|
fn inv(a : BigInt) -> BigInt {
  mod_p(a).pow(p - 2N, modulus=p)
}

///|
/// Point addition on an untwisted Edwards curve, RFC 8032 §5.2.4.
///
/// Complete: it works for any pair of valid points, including the neutral one
/// and a point with itself, so there is no branch on the inputs and nothing to
/// get wrong when a scalar multiplication happens to add a point to itself.
fn add(a : Point, b : Point) -> Point {
  let aa = mod_p(a.z * b.z)
  let bb = mod_p(aa * aa)
  let cc = mod_p(a.x * b.x)
  let dd = mod_p(a.y * b.y)
  let e = mod_p(d * cc * dd)
  let f = mod_p(bb - e)
  let g = mod_p(bb + e)
  let h = mod_p((a.x + a.y) * (b.x + b.y))
  {
    x: mod_p(aa * f * (h - cc - dd)),
    y: mod_p(aa * g * (dd - cc)),
    z: mod_p(f * g),
  }
}

///|
/// Doubling, RFC 8032 §5.2.4: the addition formulas with the two inputs made
/// equal, which turns four multiplications into squares.
fn twice(a : Point) -> Point {
  let bb = mod_p((a.x + a.y) * (a.x + a.y))
  let cc = mod_p(a.x * a.x)
  let dd = mod_p(a.y * a.y)
  let e = mod_p(cc + dd)
  let h = mod_p(a.z * a.z)
  let j = mod_p(e - 2N * h)
  { x: mod_p((bb - e) * j), y: mod_p(e * (cc - dd)), z: mod_p(e * j), }
}

///|
fn mul(e : BigInt, pt : Point) -> Point {
  let mut acc : Point = { x: 0, y: 1, z: 1, }
  let mut addend = pt
  let mut k = e
  while k > (0 : BigInt) {
    if k % 2 == (1 : BigInt) {
      acc = add(acc, addend)
    }
    addend = twice(addend)
    k = k / 2
  }
  acc
}

///|
/// Whether two projective points are the same affine point.
fn same(a : Point, b : Point) -> Bool {
  mod_p(a.x * b.z) == mod_p(b.x * a.z) && mod_p(a.y * b.z) == mod_p(b.y * a.z)
}

///|
/// The 57-byte encoding of a point, RFC 8032 §5.2.2: `y` little-endian, with the
/// low bit of `x` folded into the top bit of the last octet — which is otherwise
/// always zero, because the field is 448 bits and the encoding is 456.
fn encode(pt : Point) -> Bytes {
  let zinv = inv(pt.z)
  let y = mod_p(pt.y * zinv)
  let x = mod_p(pt.x * zinv)
  let out = Array::make(key_size, b'\x00')
  let mut acc = y
  for i in 0..<key_size {
    out[i] = (acc % 256N).to_int().to_byte()
    acc = acc / 256N
  }
  if x % 2 == (1 : BigInt) {
    out[56] = b'\x80'
  }
  Bytes::from_array(out)
}

///|
/// Decode a point, RFC 8032 §5.2.3.
///
/// The square root is the part that can fail: `x² = (y² - 1)/(d·y² - 1)` has no
/// solution for most values of `y`, and a value that is not on the curve is
/// refused rather than mapped to the nearest point that is.
fn decode(s : BytesView) -> Point raise @spec.Broken {
  guard s.length() == key_size else {
    raise @spec.Broken::Size(want=key_size, got=s.length())
  }
  let raw : FixedArray[Byte] = FixedArray::make(key_size, b'\x00')
  for i in 0..<key_size {
    raw[i] = s[i]
  }
  let sign = (raw[56].to_int() >> 7) & 1
  raw[56] = (raw[56].to_int() & 0x7F).to_byte()
  let y = le_int(Bytes::from_array(raw)[:])
  guard y < p else { raise @spec.Broken::Weak }
  // p ≡ 3 (mod 4), so a square root is a^((p+1)/4) whenever one exists at all.
  let yy = mod_p(y * y)
  let u = mod_p(yy - 1)
  let v = mod_p(d * yy - 1)
  let mut x = mod_p(u * inv(v)).pow((p + 1) / 4N, modulus=p)
  guard mod_p(v * x * x) == u else { raise @spec.Broken::Weak }
  guard !(x == (0 : BigInt) && sign == 1) else { raise @spec.Broken::Weak }
  let parity = if x % 2 == (1 : BigInt) { 1 } else { 0 }
  if parity != sign {
    x = p - x
  }
  { x, y, z: 1N, }
}

///|
/// Little-endian bytes as an integer, which is how every Ed448 scalar and
/// coordinate is written.
fn le_int(b : BytesView) -> BigInt {
  let be : Array[Byte] = []
  for i = b.length() - 1; i >= 0; i = i - 1 {
    be.push(b[i])
  }
  BigInt::from_octets(Bytes::from_array(be)[:])
}

///|
fn le_bytes(n : BigInt, length : Int32) -> Bytes {
  let be = n.to_octets(length~)
  let le : Array[Byte] = []
  for i = length - 1; i >= 0; i = i - 1 {
    le.push(be[i])
  }
  Bytes::from_array(le)
}

///|
fn join(parts : Array[BytesView]) -> Bytes {
  let out : Array[Byte] = []
  for part in parts {
    for b in part {
      out.push(b)
    }
  }
  Bytes::from_array(out)
}
