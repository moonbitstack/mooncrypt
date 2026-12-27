// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLS12-381 tower field arithmetic: Fp -> Fp2(u^2+1) -> Fp6(v^3-(u+1)) -> Fp12(w^2-v).

///|
/// Base field modulus `q`.
let q : BigInt = @big.hex(
  "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
)

///|
/// Prime subgroup order `r`.
let r : BigInt = @big.hex(
  "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
)

///|
/// BLS parameter magnitude `|x| = 0xd201000000010000` (with `x < 0`).
let bls_x : UInt64 = 0xd201000000010000UL

///|
fn fp(v : BigInt) -> BigInt {
  let m = v % q
  if m < 0N {
    m + q
  } else {
    m
  }
}

///|
fn fp_inv(a : BigInt) -> BigInt {
  pow_mod(fp(a), q - 2N, q)
}

///|
fn fp_sqrt(a : BigInt) -> BigInt? {
  let x = fp(a)
  if x == 0N {
    return Some(0N)
  }
  // q ≡ 3 (mod 4)
  let root = pow_mod(x, (q + 1N) >> 2, q)
  if fp(root * root) == x {
    Some(root)
  } else {
    None
  }
}

///|
fn pow_mod(base : BigInt, exp : BigInt, modulus : BigInt) -> BigInt {
  let mut res = 1N
  let mut b = base % modulus
  if b < 0N {
    b = b + modulus
  }
  let mut e = exp
  while e > 0N {
    if (e & 1N) == 1N {
      res = res * b % modulus
    }
    b = b * b % modulus
    e = e >> 1
  }
  res
}

///|
/// Quadratic extension element `c0 + c1*u` (`u^2 = -1`).
priv struct Fp2 {
  c0 : BigInt
  c1 : BigInt
}

///|
fn fp2_zero() -> Fp2 {
  { c0: 0N, c1: 0N, }
}

///|
fn fp2_one() -> Fp2 {
  { c0: 1N, c1: 0N, }
}

///|
fn fp2_is_zero(a : Fp2) -> Bool {
  a.c0 == 0N && a.c1 == 0N
}

///|
fn fp2_eq(a : Fp2, b : Fp2) -> Bool {
  a.c0 == b.c0 && a.c1 == b.c1
}

///|
fn fp2_add(a : Fp2, b : Fp2) -> Fp2 {
  { c0: fp(a.c0 + b.c0), c1: fp(a.c1 + b.c1), }
}

///|
fn fp2_sub(a : Fp2, b : Fp2) -> Fp2 {
  { c0: fp(a.c0 - b.c0), c1: fp(a.c1 - b.c1), }
}

///|
fn fp2_neg(a : Fp2) -> Fp2 {
  { c0: fp(0N - a.c0), c1: fp(0N - a.c1), }
}

///|
fn fp2_conj(a : Fp2) -> Fp2 {
  { c0: a.c0, c1: fp(0N - a.c1), }
}

///|
fn fp2_mul(a : Fp2, b : Fp2) -> Fp2 {
  { c0: fp(a.c0 * b.c0 - a.c1 * b.c1), c1: fp(a.c0 * b.c1 + a.c1 * b.c0), }
}

///|
fn fp2_sqr(a : Fp2) -> Fp2 {
  { c0: fp((a.c0 + a.c1) * (a.c0 - a.c1)), c1: fp(2N * a.c0 * a.c1), }
}

///|
/// Multiply by non-residue `ξ = 1 + u`.
fn fp2_mul_xi(a : Fp2) -> Fp2 {
  { c0: fp(a.c0 - a.c1), c1: fp(a.c0 + a.c1), }
}

///|
fn fp2_inv(a : Fp2) -> Fp2 {
  let t = fp_inv(fp(a.c0 * a.c0 + a.c1 * a.c1))
  { c0: fp(a.c0 * t), c1: fp((0N - a.c1) * t), }
}

///|
/// Cubic extension element `c0 + c1*v + c2*v^2` (`v^3 = ξ = 1 + u`).
priv struct Fp6 {
  c0 : Fp2
  c1 : Fp2
  c2 : Fp2
}

///|
fn fp6_zero() -> Fp6 {
  { c0: fp2_zero(), c1: fp2_zero(), c2: fp2_zero(), }
}

///|
fn fp6_one() -> Fp6 {
  { c0: fp2_one(), c1: fp2_zero(), c2: fp2_zero(), }
}

///|
fn fp6_eq(a : Fp6, b : Fp6) -> Bool {
  fp2_eq(a.c0, b.c0) && fp2_eq(a.c1, b.c1) && fp2_eq(a.c2, b.c2)
}

///|
fn fp6_add(a : Fp6, b : Fp6) -> Fp6 {
  { c0: fp2_add(a.c0, b.c0), c1: fp2_add(a.c1, b.c1), c2: fp2_add(a.c2, b.c2), }
}

///|
fn fp6_sub(a : Fp6, b : Fp6) -> Fp6 {
  { c0: fp2_sub(a.c0, b.c0), c1: fp2_sub(a.c1, b.c1), c2: fp2_sub(a.c2, b.c2), }
}

///|
fn fp6_neg(a : Fp6) -> Fp6 {
  { c0: fp2_neg(a.c0), c1: fp2_neg(a.c1), c2: fp2_neg(a.c2), }
}

///|
fn fp6_mul(a : Fp6, b : Fp6) -> Fp6 {
  let t0 = fp2_mul(a.c0, b.c0)
  let t1 = fp2_mul(a.c1, b.c1)
  let t2 = fp2_mul(a.c2, b.c2)
  let c0 = fp2_add(
    t0,
    fp2_mul_xi(
      fp2_sub(
        fp2_sub(fp2_mul(fp2_add(a.c1, a.c2), fp2_add(b.c1, b.c2)), t1),
        t2,
      ),
    ),
  )
  let c1 = fp2_add(
    fp2_sub(fp2_sub(fp2_mul(fp2_add(a.c0, a.c1), fp2_add(b.c0, b.c1)), t0), t1),
    fp2_mul_xi(t2),
  )
  let c2 = fp2_add(
    fp2_sub(fp2_sub(fp2_mul(fp2_add(a.c0, a.c2), fp2_add(b.c0, b.c2)), t0), t2),
    t1,
  )
  { c0, c1, c2, }
}

///|
fn fp6_mul_v(a : Fp6) -> Fp6 {
  { c0: fp2_mul_xi(a.c2), c1: a.c0, c2: a.c1, }
}

///|
fn fp6_inv(a : Fp6) -> Fp6 {
  let c0 = fp2_sub(fp2_sqr(a.c0), fp2_mul_xi(fp2_mul(a.c1, a.c2)))
  let c1 = fp2_sub(fp2_mul_xi(fp2_sqr(a.c2)), fp2_mul(a.c0, a.c1))
  let c2 = fp2_sub(fp2_sqr(a.c1), fp2_mul(a.c0, a.c2))
  let t = fp2_inv(
    fp2_add(
      fp2_mul(a.c0, c0),
      fp2_mul_xi(fp2_add(fp2_mul(a.c1, c2), fp2_mul(a.c2, c1))),
    ),
  )
  { c0: fp2_mul(c0, t), c1: fp2_mul(c1, t), c2: fp2_mul(c2, t), }
}

///|
/// Target field element `c0 + c1*w` (`w^2 = v`) in `Fp12`.
struct GtElem {
  c0 : Fp6
  c1 : Fp6
}

///|
pub fn GtElem::one() -> GtElem {
  { c0: fp6_one(), c1: fp6_zero(), }
}

///|
pub fn GtElem::equal(self : GtElem, other : GtElem) -> Bool {
  fp6_eq(self.c0, other.c0) && fp6_eq(self.c1, other.c1)
}

///|
pub fn GtElem::mul(self : GtElem, other : GtElem) -> GtElem {
  let aa = fp6_mul(self.c0, other.c0)
  let bb = fp6_mul(self.c1, other.c1)
  {
    c0: fp6_add(aa, fp6_mul_v(bb)),
    c1: fp6_sub(
      fp6_sub(
        fp6_mul(fp6_add(self.c0, self.c1), fp6_add(other.c0, other.c1)),
        aa,
      ),
      bb,
    ),
  }
}

///|
fn gt_sqr(a : GtElem) -> GtElem {
  let ab = fp6_mul(a.c0, a.c1)
  {
    c0: fp6_sub(
      fp6_sub(fp6_mul(fp6_add(a.c0, a.c1), fp6_add(a.c0, fp6_mul_v(a.c1))), ab),
      fp6_mul_v(ab),
    ),
    c1: fp6_add(ab, ab),
  }
}

///|
fn gt_conj(a : GtElem) -> GtElem {
  { c0: a.c0, c1: fp6_neg(a.c1), }
}

///|
fn gt_inv(a : GtElem) -> GtElem {
  let t = fp6_inv(fp6_sub(fp6_mul(a.c0, a.c0), fp6_mul_v(fp6_mul(a.c1, a.c1))))
  { c0: fp6_mul(a.c0, t), c1: fp6_neg(fp6_mul(a.c1, t)), }
}

///|
/// Raise `self` to an arbitrary non-negative integer exponent.
pub fn GtElem::pow(self : GtElem, exp : BigInt) -> GtElem {
  let mut res = GtElem::one()
  let mut b = self
  let mut e = exp
  while e > 0N {
    if (e & 1N) == 1N {
      res = res.mul(b)
    }
    b = gt_sqr(b)
    e = e >> 1
  }
  res
}

///|
let frob_v1 : Fp2 = {
  c0: 0N,
  c1: @big.hex(
    "1a0111ea397fe699ec02408663d4de85aa0d857d89759ad4897d29650fb85f9b409427eb4f49fffd8bfd00000000aaac",
  ),
}

///|
let frob_v2 : Fp2 = {
  c0: @big.hex(
    "1a0111ea397fe699ec02408663d4de85aa0d857d89759ad4897d29650fb85f9b409427eb4f49fffd8bfd00000000aaad",
  ),
  c1: 0N,
}

///|
let frob_w : Fp2 = {
  c0: @big.hex(
    "1904d3bf02bb0667c231beb4202c0d1f0fd603fd3cbd5f4f7b2443d784bab9c4f67ea53d63e7813d8d0775ed92235fb8",
  ),
  c1: @big.hex(
    "00fc3e2b36c4e03288e9e902231f9fb854a14787b6c7b36fec0c8ec971f63c5f282d5ac14d6c7ec22cf78a126ddc4af3",
  ),
}

///|
fn gt_frobenius(a : GtElem) -> GtElem {
  let c0 : Fp6 = {
    c0: fp2_conj(a.c0.c0),
    c1: fp2_mul(fp2_conj(a.c0.c1), frob_v1),
    c2: fp2_mul(fp2_conj(a.c0.c2), frob_v2),
  }
  let c1 : Fp6 = {
    c0: fp2_mul(fp2_conj(a.c1.c0), frob_w),
    c1: fp2_mul(fp2_mul(fp2_conj(a.c1.c1), frob_v1), frob_w),
    c2: fp2_mul(fp2_mul(fp2_conj(a.c1.c2), frob_v2), frob_w),
  }
  { c0, c1, }
}
