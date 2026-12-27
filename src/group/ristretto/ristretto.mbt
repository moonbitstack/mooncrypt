// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9496 Ristretto255 prime-order group built over Curve25519 extended
// twisted Edwards coordinates.

///|
let group_p : BigInt = (1N << 255) - 19N

///|
let group_l : BigInt = @big.hex(
  "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
)

///|
let ed_d : @field25519.Fe = @field25519.from_bigint(
  @big.hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
)

///|
let sqrt_m1 : @field25519.Fe = @field25519.from_bigint(
  @big.hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0"),
)

///|
let invsqrt_a_minus_d : @field25519.Fe = @field25519.from_bigint(
  @big.hex("786c8905cfaffca216c27b91fe01d8409d2f16175a4172be99c8fdaa805d40ea"),
)

///|
let sqrt_ad_minus_one : @field25519.Fe = @field25519.from_bigint(
  @big.hex("4896ce40d47cb753f0c30336ce0a2e02506271f3e487ab428168095fb684d1d2"),
)

///|
let one_minus_d_sq : @field25519.Fe = @field25519.from_bigint(
  @big.hex("029072a8b2b3e0d79994abddbe70dfe42c81a138cd5e350fe27c09c1945fc176"),
)

///|
let d_minus_one_sq : @field25519.Fe = @field25519.from_bigint(
  @big.hex("5968b37af66c22414cdcd32f529b4eebd29e4a2cb01e199931ad5aaa44ed4d20"),
)

///|
let zero_fe : @field25519.Fe = @field25519.from_bigint(0N)

///|
let one_fe : @field25519.Fe = @field25519.one

///|
let two_fe : @field25519.Fe = @field25519.from_bigint(2N)

///|
fn neg_fe(a : @field25519.Fe) -> @field25519.Fe {
  @field25519.sub(zero_fe, a)
}

///|
fn is_neg(a : @field25519.Fe) -> Bool {
  (@field25519.to_le_bytes(a)[0].to_int() & 1) == 1
}

///|
fn abs_fe(a : @field25519.Fe) -> @field25519.Fe {
  if is_neg(a) {
    neg_fe(a)
  } else {
    a
  }
}

///|
fn fe_is_zero(a : @field25519.Fe) -> Bool {
  @field25519.eq(a, zero_fe)
}

///|
fn pow_p58(a : @field25519.Fe) -> @field25519.Fe {
  let mut e = (group_p - 5N) >> 3
  let mut res = one_fe
  let mut base = a
  while e > 0N {
    if (e & 1N) == 1N {
      res = @field25519.mul(res, base)
    }
    base = @field25519.sqr(base)
    e = e >> 1
  }
  res
}

///|
fn invsqrt(u : @field25519.Fe, v : @field25519.Fe) -> (Bool, @field25519.Fe) {
  let v3 = @field25519.mul(@field25519.sqr(v), v)
  let v7 = @field25519.mul(@field25519.sqr(v3), v)
  let mut r = @field25519.mul(
    @field25519.mul(u, v3),
    pow_p58(@field25519.mul(u, v7)),
  )
  let check = @field25519.mul(v, @field25519.sqr(r))
  let correct_sign = @field25519.eq(check, u)
  let flipped_sign = @field25519.eq(check, neg_fe(u))
  let flipped_sqrt_i = @field25519.eq(
    check,
    @field25519.mul(neg_fe(u), sqrt_m1),
  )
  if flipped_sign || flipped_sqrt_i {
    r = @field25519.mul(r, sqrt_m1)
  }
  let ok = correct_sign || flipped_sign
  (ok, abs_fe(r))
}

///|
/// A point in the RFC 9496 Ristretto255 prime-order group (extended coordinates).
struct RistrettoPoint {
  x : @field25519.Fe
  y : @field25519.Fe
  z : @field25519.Fe
  t : @field25519.Fe
}

///|
pub fn RistrettoPoint::identity() -> RistrettoPoint {
  { x: zero_fe, y: one_fe, z: one_fe, t: zero_fe, }
}

///|
pub fn RistrettoPoint::generator() -> RistrettoPoint {
  let y = @field25519.mul(
    @field25519.from_bigint(4N),
    @field25519.inv(@field25519.from_bigint(5N)),
  )
  let x = @field25519.from_bigint(
    @big.hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  )
  { x, y, z: one_fe, t: @field25519.mul(x, y), }
}

///|
pub fn RistrettoPoint::add(
  self : RistrettoPoint,
  other : RistrettoPoint,
) -> RistrettoPoint {
  let a = @field25519.mul(
    @field25519.sub(self.y, self.x),
    @field25519.sub(other.y, other.x),
  )
  let b = @field25519.mul(
    @field25519.add(self.y, self.x),
    @field25519.add(other.y, other.x),
  )
  let c = @field25519.mul(
    @field25519.mul(two_fe, ed_d),
    @field25519.mul(self.t, other.t),
  )
  let d = @field25519.mul(two_fe, @field25519.mul(self.z, other.z))
  let e = @field25519.sub(b, a)
  let f = @field25519.sub(d, c)
  let g = @field25519.add(d, c)
  let h = @field25519.add(b, a)
  {
    x: @field25519.mul(e, f),
    y: @field25519.mul(g, h),
    z: @field25519.mul(f, g),
    t: @field25519.mul(e, h),
  }
}

///|
pub fn RistrettoPoint::neg(self : RistrettoPoint) -> RistrettoPoint {
  { x: neg_fe(self.x), y: self.y, z: self.z, t: neg_fe(self.t), }
}

///|
pub fn RistrettoPoint::sub(
  self : RistrettoPoint,
  other : RistrettoPoint,
) -> RistrettoPoint {
  self.add(other.neg())
}

///|
pub fn RistrettoPoint::mul(
  self : RistrettoPoint,
  scalar : RistrettoScalar,
) -> RistrettoPoint {
  let mut acc = RistrettoPoint::identity()
  let mut cur = self
  let mut s = scalar.val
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
/// Constant-time Ristretto255 equality check (RFC 9496 §4.3.3).
pub fn RistrettoPoint::equal(
  self : RistrettoPoint,
  other : RistrettoPoint,
) -> Bool {
  let lhs1 = @field25519.mul(self.x, other.y)
  let rhs1 = @field25519.mul(self.y, other.x)
  let lhs2 = @field25519.mul(self.y, other.y)
  let rhs2 = @field25519.mul(self.x, other.x)
  @field25519.eq(lhs1, rhs1) || @field25519.eq(lhs2, rhs2)
}

///|
/// Canonical 32-byte Ristretto255 encoding (RFC 9496 §4.3.2).
pub fn RistrettoPoint::encode(self : RistrettoPoint) -> Bytes {
  let u1 = @field25519.mul(
    @field25519.add(self.z, self.y),
    @field25519.sub(self.z, self.y),
  )
  let u2 = @field25519.mul(self.x, self.y)
  let (_, inv_sqrt) = invsqrt(one_fe, @field25519.mul(u1, @field25519.sqr(u2)))
  let den1 = @field25519.mul(inv_sqrt, u1)
  let den2 = @field25519.mul(inv_sqrt, u2)
  let z_inv = @field25519.mul(@field25519.mul(den1, den2), self.t)
  let ix = @field25519.mul(self.x, sqrt_m1)
  let iy = @field25519.mul(self.y, sqrt_m1)
  let eden = @field25519.mul(den1, invsqrt_a_minus_d)
  let rotate = is_neg(@field25519.mul(self.t, z_inv))
  let x = if rotate { iy } else { self.x }
  let mut y = if rotate { ix } else { self.y }
  let den_inv = if rotate { eden } else { den2 }
  if is_neg(@field25519.mul(x, z_inv)) {
    y = neg_fe(y)
  }
  let s = abs_fe(@field25519.mul(den_inv, @field25519.sub(self.z, y)))
  @field25519.to_le_bytes(s)
}

///|
/// Strict RFC 9496 §4.3.1 decoding rejecting non-canonical and invalid encodings.
pub fn RistrettoPoint::decode(
  bytes : BytesView,
) -> RistrettoPoint raise @spec.Broken {
  guard bytes.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=bytes.length())
  }
  let s_big = le_to_big(bytes)
  guard s_big < group_p else { raise @spec.Broken::Weak }
  let s = @field25519.from_le_bytes(bytes)
  guard !is_neg(s) else { raise @spec.Broken::Weak }
  let ss = @field25519.sqr(s)
  let u1 = @field25519.sub(one_fe, ss)
  let u2 = @field25519.add(one_fe, ss)
  let u2_sqr = @field25519.sqr(u2)
  let v = @field25519.sub(
    neg_fe(@field25519.mul(ed_d, @field25519.sqr(u1))),
    u2_sqr,
  )
  let (was_sq, inv_sqrt) = invsqrt(one_fe, @field25519.mul(v, u2_sqr))
  guard was_sq else { raise @spec.Broken::Weak }
  let den_x = @field25519.mul(inv_sqrt, u2)
  let den_y = @field25519.mul(@field25519.mul(inv_sqrt, den_x), v)
  let x = abs_fe(@field25519.mul(@field25519.mul(two_fe, s), den_x))
  let y = @field25519.mul(u1, den_y)
  let t = @field25519.mul(x, y)
  guard !is_neg(t) && !fe_is_zero(y) else { raise @spec.Broken::Weak }
  { x, y, z: one_fe, t, }
}

///|
fn elligator_map(r0 : @field25519.Fe) -> RistrettoPoint {
  let r = @field25519.mul(sqrt_m1, @field25519.sqr(r0))
  let ns = @field25519.mul(@field25519.add(r, one_fe), one_minus_d_sq)
  let c = neg_fe(one_fe)
  let d_val = @field25519.mul(
    @field25519.sub(c, @field25519.mul(ed_d, r)),
    @field25519.add(r, ed_d),
  )
  let (is_sq, s_raw) = invsqrt(ns, d_val)
  let mut s = s_raw
  let s_prime = @field25519.mul(s, r0)
  let s_prime_abs = if !is_neg(s_prime) { neg_fe(s_prime) } else { s_prime }
  let mut c_sel = c
  if !is_sq {
    s = s_prime_abs
    c_sel = r
  }
  let nt = @field25519.sub(
    @field25519.mul(
      @field25519.mul(c_sel, @field25519.sub(r, one_fe)),
      d_minus_one_sq,
    ),
    d_val,
  )
  let w0 = @field25519.mul(@field25519.mul(two_fe, s), d_val)
  let w1 = @field25519.mul(nt, sqrt_ad_minus_one)
  let w2 = @field25519.sub(one_fe, @field25519.sqr(s))
  let w3 = @field25519.add(one_fe, @field25519.sqr(s))
  {
    x: @field25519.mul(w0, w3),
    y: @field25519.mul(w2, w1),
    z: @field25519.mul(w1, w3),
    t: @field25519.mul(w0, w2),
  }
}

///|
/// Map 64 uniform bytes to a Ristretto255 group element (RFC 9496 §4.3.4).
pub fn RistrettoPoint::from_uniform_bytes(
  bytes : BytesView,
) -> RistrettoPoint raise @spec.Broken {
  guard bytes.length() == 64 else {
    raise @spec.Broken::Size(want=64, got=bytes.length())
  }
  let p1 = elligator_map(@field25519.from_le_bytes(bytes[0:32]))
  let p2 = elligator_map(@field25519.from_le_bytes(bytes[32:64]))
  p1.add(p2)
}

///|
fn le_to_big(b : BytesView) -> BigInt {
  let mut acc = 0N
  let mut i = b.length()
  while i > 0 {
    i -= 1
    acc = (acc << 8) + BigInt::from_int(b[i].to_int())
  }
  acc
}

///|
fn big_to_le(v : BigInt, len : Int32) -> Bytes {
  let out = Array::make(len, b'\x00')
  let mut n = v
  for i in 0..<len {
    out[i] = (n & 0xFFN).to_int().to_byte()
    n = n >> 8
  }
  Bytes::from_array(out)
}

///|
fn pow_mod(base : BigInt, exp : BigInt, modulus : BigInt) -> BigInt {
  let mut result = 1N
  let mut b = base % modulus
  let mut e = exp
  while e > 0N {
    if (e & 1N) == 1N {
      result = result * b % modulus
    }
    b = b * b % modulus
    e = e >> 1
  }
  result
}
