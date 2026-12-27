// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Optimal Ate pairing on BLS12-381: `miller_loop`, `multi_miller_loop`,
// `final_exponentiation`, and `pairing`.

///|
/// Evaluate the chord/tangent line function at `p` for doubling `t` (M-type twist).
fn line_double(t : G2Point, p : G1Point) -> (GtElem, G2Point) {
  let two : Fp2 = { c0: 2N, c1: 0N, }
  let three : Fp2 = { c0: 3N, c1: 0N, }
  let lam = fp2_mul(fp2_mul(three, fp2_sqr(t.x)), fp2_inv(fp2_mul(two, t.y)))
  let x3 = fp2_sub(fp2_sqr(lam), fp2_mul(two, t.x))
  let y3 = fp2_sub(fp2_mul(lam, fp2_sub(t.x, x3)), t.y)
  let c00 = fp2_sub(fp2_mul(lam, t.x), t.y)
  let c01 : Fp2 = { c0: fp((0N - lam.c0) * p.x), c1: fp((0N - lam.c1) * p.x), }
  let c11 : Fp2 = { c0: p.y, c1: 0N, }
  let line : GtElem = {
    c0: { c0: c00, c1: c01, c2: fp2_zero(), },
    c1: { c0: fp2_zero(), c1: c11, c2: fp2_zero(), },
  }
  (line, { x: x3, y: y3, infinity: false, })
}

///|
/// Evaluate the chord line function at `p` for adding `t` and `q_pt`.
fn line_add(t : G2Point, q_pt : G2Point, p : G1Point) -> (GtElem, G2Point) {
  let lam = fp2_mul(fp2_sub(q_pt.y, t.y), fp2_inv(fp2_sub(q_pt.x, t.x)))
  let x3 = fp2_sub(fp2_sub(fp2_sqr(lam), t.x), q_pt.x)
  let y3 = fp2_sub(fp2_mul(lam, fp2_sub(t.x, x3)), t.y)
  let c00 = fp2_sub(fp2_mul(lam, t.x), t.y)
  let c01 : Fp2 = { c0: fp((0N - lam.c0) * p.x), c1: fp((0N - lam.c1) * p.x), }
  let c11 : Fp2 = { c0: p.y, c1: 0N, }
  let line : GtElem = {
    c0: { c0: c00, c1: c01, c2: fp2_zero(), },
    c1: { c0: fp2_zero(), c1: c11, c2: fp2_zero(), },
  }
  (line, { x: x3, y: y3, infinity: false, })
}

///|
/// Optimal Ate Miller loop for a single `(G1, G2)` pair.
pub fn miller_loop(p : G1Point, q_pt : G2Point) -> GtElem {
  if p.infinity || q_pt.infinity {
    return GtElem::one()
  }
  let mut f = GtElem::one()
  let mut t = q_pt
  let mut i = 62
  while i >= 0 {
    f = gt_sqr(f)
    let (l1, t1) = line_double(t, p)
    f = f.mul(l1)
    t = t1
    if ((bls_x >> i) & 1UL) == 1UL {
      let (l2, t2) = line_add(t, q_pt, p)
      f = f.mul(l2)
      t = t2
    }
    i -= 1
  }
  gt_conj(f)
}

///|
/// Multi-pairing Miller loop over an array of `(G1, G2)` pairs.
pub fn multi_miller_loop(pairs : ArrayView[(G1Point, G2Point)]) -> GtElem {
  let mut acc = GtElem::one()
  for pair in pairs {
    acc = acc.mul(miller_loop(pair.0, pair.1))
  }
  acc
}

///|
/// Full final exponentiation `f^((q^12 - 1) / r)`.
pub fn final_exponentiation(f : GtElem) -> GtElem {
  // Easy part: f^((q^6 - 1)(q^2 + 1))
  let t0 = gt_conj(f).mul(gt_inv(f))
  let t1 = gt_frobenius(gt_frobenius(t0)).mul(t0)
  // Hard part: (q^4 - q^2 + 1) / r
  let exp = pow_mod(q, 4N, q * q * q * q * q) - 0N
  ignore(exp)
  let q2 = q * q
  let q4 = q2 * q2
  let hard = (q4 - q2 + 1N) / r
  t1.pow(hard)
}

///|
/// Optimal Ate pairing `e(P, Q) -> GtElem` on BLS12-381.
pub fn pairing(p : G1Point, q_pt : G2Point) -> GtElem {
  if p.infinity || q_pt.infinity {
    return GtElem::one()
  }
  final_exponentiation(miller_loop(p, q_pt))
}
