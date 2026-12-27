// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
using @bigint {type BigInt}

///|
/// The recommended curve of GB/T 32918.5-2017 §A.2.
priv struct Curve {
  p : BigInt
  a : BigInt
  b : BigInt
  n : BigInt
  gx : BigInt
  gy : BigInt
}

///|
let curve : Curve = {
  p: @big.hex(
    "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF",
  ),
  a: @big.hex(
    "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC",
  ),
  b: @big.hex(
    "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93",
  ),
  n: @big.hex(
    "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123",
  ),
  gx: @big.hex(
    "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7",
  ),
  gy: @big.hex(
    "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0",
  ),
}

///|
/// The coordinate width in bytes, and the width of each half of a signature.
pub let size : Int32 = 32

///|
/// The default identity a signature is bound to (GB/T 32918.2-2016 §5.5). It is
/// not a secret and not a key; it separates one application's signatures from
/// another's, the way a domain separator does.
pub let default_id : Bytes = b"1234567812345678"

///|
fn field(v : BigInt) -> BigInt {
  let m = v % curve.p
  if m < (0 : BigInt) {
    m + curve.p
  } else {
    m
  }
}

///|
fn order(v : BigInt) -> BigInt {
  let m = v % curve.n
  if m < (0 : BigInt) {
    m + curve.n
  } else {
    m
  }
}

///|
/// A point in Jacobian coordinates, so a scalar multiplication pays one
/// inversion at the end instead of one at every step.
priv struct Jac {
  x : BigInt
  y : BigInt
  z : BigInt
}

///|
let infinity : Jac = { x: 1, y: 1, z: 0, }

///|
fn jdouble(q : Jac) -> Jac {
  if q.z == (0 : BigInt) || q.y == (0 : BigInt) {
    return infinity
  }
  let xx = field(q.x * q.x)
  let yy = field(q.y * q.y)
  let yyyy = field(yy * yy)
  let zz = field(q.z * q.z)
  let s = field(2 * ((q.x + yy) * (q.x + yy) - xx - yyyy))
  let m = field(3 * xx + curve.a * zz * zz)
  let t = field(m * m - 2 * s)
  {
    x: t,
    y: field(m * (s - t) - 8 * yyyy),
    z: field((q.y + q.z) * (q.y + q.z) - yy - zz),
  }
}

///|
fn jadd(a : Jac, b : Jac) -> Jac {
  if a.z == (0 : BigInt) {
    return b
  }
  if b.z == (0 : BigInt) {
    return a
  }
  let z1z1 = field(a.z * a.z)
  let z2z2 = field(b.z * b.z)
  let u1 = field(a.x * z2z2)
  let u2 = field(b.x * z1z1)
  let s1 = field(a.y * b.z * z2z2)
  let s2 = field(b.y * a.z * z1z1)
  let h = field(u2 - u1)
  let r = field(2 * (s2 - s1))
  if h == (0 : BigInt) {
    return if r == (0 : BigInt) { jdouble(a) } else { infinity }
  }
  let i = field(4 * h * h)
  let j = field(h * i)
  let v = field(u1 * i)
  let x = field(r * r - j - 2 * v)
  {
    x,
    y: field(r * (v - x) - 2 * s1 * j),
    z: field(((a.z + b.z) * (a.z + b.z) - z1z1 - z2z2) * h),
  }
}

///|
/// `[k]P`, ladder-shaped: every bit costs one addition and one doubling
/// whatever its value.
fn jmul(k : BigInt, pt : Jac) -> Jac {
  if pt.z == (0 : BigInt) || k == (0 : BigInt) {
    return infinity
  }
  let mut r0 = infinity
  let mut r1 = pt
  for i = @ec.bits(k) - 1; i >= 0; i = i - 1 {
    if (k >> i) % 2 == (1 : BigInt) {
      r0 = jadd(r0, r1)
      r1 = jdouble(r1)
    } else {
      r1 = jadd(r0, r1)
      r0 = jdouble(r0)
    }
  }
  r0
}

///|
fn affine(q : Jac) -> (BigInt, BigInt, Bool) {
  if q.z == (0 : BigInt) {
    return (0, 0, true)
  }
  let zi = @ec.inv(q.z, curve.p)
  let zi2 = field(zi * zi)
  (field(q.x * zi2), field(q.y * zi2 * zi), false)
}

///|
fn generator() -> Jac {
  { x: curve.gx, y: curve.gy, z: 1, }
}

///|
/// A verification key: the public point.
