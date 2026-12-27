// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9496 Decaf448 prime-order group over Ed448 (`p = 2^448 - 2^224 - 1`).

///|
let p448 : BigInt = (1N << 448) - (1N << 224) - 1N

///|
let d448 : BigInt = p448 - 39081N

///|
let l448 : BigInt = @big.hex(
  "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
)

///|
fn f448(x : BigInt) -> BigInt {
  let r = x % p448
  if r < 0N {
    r + p448
  } else {
    r
  }
}

///|
fn inv448(x : BigInt) -> BigInt {
  pow_mod(f448(x), p448 - 2N, p448)
}

///|
fn is_neg448(x : BigInt) -> Bool {
  (f448(x) & 1N) == 1N
}

///|
fn abs448(x : BigInt) -> BigInt {
  let v = f448(x)
  if is_neg448(v) {
    f448(0N - v)
  } else {
    v
  }
}

///|
fn invsqrt448(v : BigInt) -> (Bool, BigInt) {
  let x = f448(v)
  if x == 0N {
    return (true, 0N)
  }
  // p448 ≡ 3 (mod 4), so sqrt(x^-1) = x^((p-3)/4) when x is a quadratic residue.
  let e = (p448 - 3N) >> 2
  let r = pow_mod(x, e, p448)
  let ok = f448(r * r * x) == 1N
  (ok, abs448(r))
}

///|
/// A point in the RFC 9496 Decaf448 prime-order group (projective coordinates).
struct Decaf448Point {
  x : BigInt
  y : BigInt
  z : BigInt
  t : BigInt
}

///|
pub fn Decaf448Point::identity() -> Decaf448Point {
  { x: 0N, y: 1N, z: 1N, t: 0N, }
}

///|
pub fn Decaf448Point::generator() -> Decaf448Point {
  // Decaf448 canonical basepoint (2 * Ed448 basepoint in Edwards coordinates).
  let gx = @big.hex(
    "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
  )
  let gy = @big.hex(
    "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
  )
  let g : Decaf448Point = { x: gx, y: gy, z: 1N, t: f448(gx * gy), }
  g.add(g)
}

///|
pub fn Decaf448Point::add(
  self : Decaf448Point,
  other : Decaf448Point,
) -> Decaf448Point {
  let a = f448(self.x * other.x)
  let b = f448(self.y * other.y)
  let c = f448(d448 * self.t * other.t)
  let d = f448(self.z * other.z)
  let e = f448((self.x + self.y) * (other.x + other.y) - a - b)
  let f = f448(d - c)
  let g = f448(d + c)
  let h = f448(b - a)
  { x: f448(e * f), y: f448(g * h), z: f448(f * g), t: f448(e * h), }
}

///|
pub fn Decaf448Point::neg(self : Decaf448Point) -> Decaf448Point {
  { x: f448(0N - self.x), y: self.y, z: self.z, t: f448(0N - self.t), }
}

///|
pub fn Decaf448Point::mul(
  self : Decaf448Point,
  scalar : BigInt,
) -> Decaf448Point {
  let mut s = scalar % l448
  if s < 0N {
    s = s + l448
  }
  let mut acc = Decaf448Point::identity()
  let mut cur = self
  while s > 0N {
    if (s & 1N) == 1N {
      acc = acc.add(cur)
    }
    cur = cur.add(cur)
    s = s >> 1
  }
  acc
}

///|
pub fn Decaf448Point::equal(
  self : Decaf448Point,
  other : Decaf448Point,
) -> Bool {
  f448(self.x * other.y) == f448(self.y * other.x)
}

///|
/// RFC 9496 §5.3.2 canonical 56-byte Decaf448 encoding.
pub fn Decaf448Point::encode(self : Decaf448Point) -> Bytes {
  let u1 = f448((self.x + self.t) * (self.x - self.t))
  let (_, inv_sqrt) = invsqrt448(f448(u1 * self.x * self.x))
  let ratio = abs448(f448(inv_sqrt * u1 * self.z))
  let u2 = f448(ratio * self.t)
  let s = abs448(f448(inv448(f448(self.x)) * (self.z - u2) * 2N))
  let s_clean = if self.x == 0N { 0N } else { s }
  big_to_le(s_clean, 56)
}

///|
/// Strict RFC 9496 §5.3.1 Decaf448 decoding.
pub fn Decaf448Point::decode(
  bytes : BytesView,
) -> Decaf448Point raise @spec.Broken {
  guard bytes.length() == 56 else {
    raise @spec.Broken::Size(want=56, got=bytes.length())
  }
  let s = le_to_big(bytes)
  guard s < p448 && !is_neg448(s) else { raise @spec.Broken::Weak }
  let ss = f448(s * s)
  let z = f448(1N + ss)
  let u1 = f448(1N - ss)
  let u2 = f448(u1 * u1 - 4N * d448 * ss)
  let (ok, v) = invsqrt448(f448(u2 * z * z))
  guard ok else { raise @spec.Broken::Weak }
  let w = if is_neg448(f448(2N * s * v * z)) { f448(0N - v) } else { v }
  let x = f448(2N * s * w * z)
  let y = f448(u1 * w)
  let t = f448(x * y * inv448(z))
  guard z != 0N else { raise @spec.Broken::Weak }
  { x, y, z, t, }
}
