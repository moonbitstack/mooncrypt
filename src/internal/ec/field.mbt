// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn field_of(curve : Curve) -> Field {
  let p_big = params(curve).p
  let k = (bits(p_big) + 31) / 32
  let kk = k * 4
  let p = limbs_from_be(p_big.to_octets(length=kk)[:], k)
  let mut inv = 1UL
  for _ in 0..<5 {
    inv = (inv * (2UL - ((p[0] * inv) & limb_mask))) & limb_mask
  }
  let n0 = (0x100000000UL - inv) & limb_mask
  let r = (1 : BigInt) << (32 * k)
  let r2 = limbs_from_be((r * r % p_big).to_octets(length=kk)[:], k)
  let one = limbs_from_be((r % p_big).to_octets(length=kk)[:], k)
  let exp = p_big - (2 : BigInt)
  let pool = FixedArray::make(pool_depth, FixedArray::make(0, 0UL))
  for i in 0..<pool_depth {
    pool.unsafe_set(i, FixedArray::make(k, 0UL))
  }
  let base : Field = {
    k,
    p,
    n0,
    r2,
    one,
    a: FixedArray::make(k, 0UL),
    exp: limbs_from_be(exp.to_octets(length=kk)[:], k),
    exp_bits: bits(exp),
    a_kind: 2,
    scratch: FixedArray::make(2 * k + 2, 0UL),
    pool,
    used: FixedArray::make(1, 0),
  }
  // `ffrom` hands back a pool slot, and this one has to outlive the pool: it is
  // the curve's `a`, read on every doubling.
  let a = copy_limbs(ffrom(params(curve).a, base), k)
  release(base, 0)
  let a_kind = if params(curve).a == (0 : BigInt) {
    0
  } else if params(curve).a + (3 : BigInt) == p_big {
    1
  } else {
    2
  }
  {
    k,
    p,
    n0,
    r2,
    one,
    a,
    exp: base.exp,
    exp_bits: base.exp_bits,
    a_kind,
    scratch: base.scratch,
    pool: base.pool,
    used: base.used,
  }
}

///|
/// A point in Jacobian coordinates over the limb field.
priv struct Jp {
  x : Fp
  y : Fp
  z : Fp
}

///|
fn jp_infinity(f : Field) -> Jp {
  {
    x: FixedArray::make(f.k, 0UL),
    y: FixedArray::make(f.k, 0UL),
    z: FixedArray::make(f.k, 0UL),
  }
}

///|
/// All ones when every limb is zero, zero otherwise — the mask form of
/// [`fis_zero`], so a caller can select without branching.
fn fzero_mask(a : Fp, k : Int32) -> UInt64 {
  let mut acc = 0UL
  for i in 0..<k {
    acc = acc | a.unsafe_get(i)
  }
  ((acc | (0UL - acc)) >> 63) - 1UL
}

///|
/// `a` where `mask` is all ones, `b` where it is zero.

///|
/// `a` where `mask` is all ones, `b` where it is zero, written over `a`. Every fold of an exceptional case in the
/// point arithmetic ends on a value it owns, so the three allocations a
/// [`fselect`] would need — twelve per addition, once per bit of the ladder —
/// buy nothing there.
fn fselect_into(mask : UInt64, a : Fp, b : Fp, k : Int32) -> Unit {
  for i in 0..<k {
    a.unsafe_set(
      i,
      a.unsafe_get(i) ^ (mask & (b.unsafe_get(i) ^ a.unsafe_get(i))),
    )
  }
}

///|
/// `2P` in Jacobian coordinates, evaluated unconditionally: the exceptional
/// inputs are folded in by [`jp_double`], so the arithmetic itself has no
/// branch. The branch here is on the curve's `a`, which is public.
fn jp_double_raw(p : Jp, f : Field) -> Jp {
  let at = mark(f)
  let zz = fsqr(p.z, f)
  let yy = fsqr(p.y, f)
  let yz = fadd(p.y, p.z, f)
  let z3 = fsub(fsub(fsqr(yz, f), yy, f), zz, f)
  if f.a_kind == 1 {
    // dbl-2001-b, for `a = -3`: `3(X - Z²)(X + Z²)` replaces the `3X² + aZ⁴`
    // of the general formula with a single multiplication, and `X·Y²` is used
    // twice, so the doubling costs three multiplications and five squarings
    // where the general one costs two and eight.
    let beta = fmul(p.x, yy, f)
    let two_beta = fadd(beta, beta, f)
    let four_beta = fadd(two_beta, two_beta, f)
    let eight_beta = fadd(four_beta, four_beta, f)
    let diff = fsub(p.x, zz, f)
    let alpha = fmul(fadd(p.x, zz, f), fadd(fadd(diff, diff, f), diff, f), f)
    let x3 = fsub(fsqr(alpha, f), eight_beta, f)
    let gamma2 = fsqr(yy, f)
    let two_gamma2 = fadd(gamma2, gamma2, f)
    let four_gamma2 = fadd(two_gamma2, two_gamma2, f)
    let eight_gamma2 = fadd(four_gamma2, four_gamma2, f)
    let y3 = fsub(fmul(alpha, fsub(four_beta, x3, f), f), eight_gamma2, f)
    return settled(x3, y3, z3, f, at)
  }
  let xx = fsqr(p.x, f)
  let yyyy = fsqr(yy, f)
  let xyy = fadd(p.x, yy, f)
  let inner = fsub(fsub(fsqr(xyy, f), xx, f), yyyy, f)
  let s = fadd(inner, inner, f)
  let azz = if f.a_kind == 0 {
    FixedArray::make(f.k, 0UL)
  } else {
    fmul(f.a, fsqr(zz, f), f)
  }
  let m = fadd(fadd(fadd(xx, xx, f), xx, f), azz, f)
  let t = fsub(fsqr(m, f), fadd(s, s, f), f)
  let st = fsub(s, t, f)
  let mst = fmul(m, st, f)
  let two_yyyy = fadd(yyyy, yyyy, f)
  let four_yyyy = fadd(two_yyyy, two_yyyy, f)
  let eight_yyyy = fadd(four_yyyy, four_yyyy, f)
  settled(t, fsub(mst, eight_yyyy, f), z3, f, at)
}

///|
/// The result of a point operation, taken out of the pool: a point outlives the
/// expression that built it, so its three coordinates are copied to arrays of
/// their own before the temporaries are handed back.
fn settled(x : Fp, y : Fp, z : Fp, f : Field, at : Int32) -> Jp {
  let out = {
    x: copy_limbs(x, f.k),
    y: copy_limbs(y, f.k),
    z: copy_limbs(z, f.k),
  }
  release(f, at)
  out
}

///|
/// `2P`. The doubling is already total on the inputs that occur here: a `z` of
/// zero stays zero through `z3 = (y+z)^2 - y^2 - z^2`, so the point at infinity
/// maps to itself without a mask, and a point of order two — the only other
/// exceptional input — cannot exist on a curve of prime order.
fn jp_double(p : Jp, f : Field) -> Jp {
  jp_double_raw(p, f)
}

///|
/// `P + Q` in Jacobian coordinates, `add-2007-bl`, evaluated unconditionally.
fn jp_add_raw(a : Jp, b : Jp, f : Field) -> Jp {
  let at = mark(f)
  let z1z1 = fsqr(a.z, f)
  let z2z2 = fsqr(b.z, f)
  let u1 = fmul(a.x, z2z2, f)
  let u2 = fmul(b.x, z1z1, f)
  let s1 = fmul(fmul(a.y, b.z, f), z2z2, f)
  let s2 = fmul(fmul(b.y, a.z, f), z1z1, f)
  let h = fsub(u2, u1, f)
  let dr = fsub(s2, s1, f)
  let r = fadd(dr, dr, f)
  let hh = fsqr(h, f)
  let i = fadd(hh, hh, f)
  let i = fadd(i, i, f)
  let j = fmul(h, i, f)
  let v = fmul(u1, i, f)
  let x3 = fsub(fsub(fsqr(r, f), j, f), fadd(v, v, f), f)
  let rvx = fmul(r, fsub(v, x3, f), f)
  let s1j = fmul(s1, j, f)
  let y3 = fsub(rvx, fadd(s1j, s1j, f), f)
  let zz = fadd(a.z, b.z, f)
  let z3 = fmul(fsub(fsub(fsqr(zz, f), z1z1, f), z2z2, f), h, f)
  settled(x3, y3, z3, f, at)
}

///|
/// `P + Q`, correct for every pair except `Q = P`, which the law sends to
/// infinity instead of `2P`. That case is out of reach in the windowed ladder:
/// both operands are multiples of the one base point, so they are equal only
/// when the scalar prefix happens to satisfy `16A ≡ d (mod n)`, one scalar in
/// `2^252` and never the ones a caller picks. When `h` is zero the raw sum has
/// `z = 0`, the point at infinity. An infinity on either side is folded in with
/// a mask, so the operation count stays fixed.
fn jp_add(a : Jp, b : Jp, f : Field) -> Jp {
  let out = jp_add_raw(a, b, f)
  let all = 0xFFFFFFFFFFFFFFFFUL
  let a_gone = fzero_mask(a.z, f.k)
  let b_gone = fzero_mask(b.z, f.k)
  fselect_into(a_gone, out.x, b.x, f.k)
  fselect_into(a_gone, out.y, b.y, f.k)
  fselect_into(a_gone, out.z, b.z, f.k)
  let only_b = b_gone & (a_gone ^ all)
  fselect_into(only_b, out.x, a.x, f.k)
  fselect_into(only_b, out.y, a.y, f.k)
  fselect_into(only_b, out.z, a.z, f.k)
  out
}

///|
/// All ones when `i == digit`, zero otherwise: the table scan below must not
/// branch on the digit it is looking for.
fn digit_mask(i : Int32, digit : Int32) -> UInt64 {
  let diff = (i ^ digit).to_uint64()
  ((diff | (0UL - diff)) >> 63) - 1UL
}

///|
/// `digit·P` for a secret `digit < 16`: the whole table is read and the match
/// kept with a mask, so the work does not depend on which multiple was asked
/// for — an indexed read would put the scalar into the cache line pattern.
fn window_lookup(table : FixedArray[Jp], digit : Int32, f : Field) -> Jp {
  let out = jp_infinity(f)
  let k = f.k
  for i in 0..<16 {
    // No `if mask != 0`: the branch would be taken exactly once, in the
    // position of the digit, which is the one thing the scan exists to hide.
    let mask = digit_mask(i, digit)
    let e = table.unsafe_get(i)
    for j in 0..<k {
      out.x.unsafe_set(
        j,
        out.x.unsafe_get(j) ^ (mask & (e.x.unsafe_get(j) ^ out.x.unsafe_get(j))),
      )
      out.y.unsafe_set(
        j,
        out.y.unsafe_get(j) ^ (mask & (e.y.unsafe_get(j) ^ out.y.unsafe_get(j))),
      )
      out.z.unsafe_set(
        j,
        out.z.unsafe_get(j) ^ (mask & (e.z.unsafe_get(j) ^ out.z.unsafe_get(j))),
      )
    }
  }
  out
}

///|
/// The small multiples `P, 2P, … 15P` in Jacobian coordinates.
fn table_of(base : Jp, f : Field) -> FixedArray[Jp] {
  let table = FixedArray::make(16, jp_infinity(f))
  for i in 0..<16 {
    table.unsafe_set(i, jp_infinity(f))
  }
  table.unsafe_set(1, base)
  // 2P comes from the doubling formula: the addition law leaves the
  // equal-points case to infinity, which is what the ladder wants and not what
  // a table wants. From there (i-1)·P and P differ by P, which they never do.
  table.unsafe_set(2, jp_double(base, f))
  for i in 3..<16 {
    table.unsafe_set(i, jp_add(table.unsafe_get(i - 1), base, f))
  }
  table
}

///|
/// Nibble `i` of a scalar held big-endian, counting from the top.
fn digit_at(scalar : BytesView, i : Int32) -> Int32 {
  let byte = scalar.unsafe_get(i / 2).to_int()
  if i % 2 == 0 {
    (byte >> 4) & 0xF
  } else {
    byte & 0xF
  }
}

///|
/// A Jacobian point as an affine one: 0 and the point at infinity are the same
/// thing here, and the inverse is the one place a scalar multiplication can
/// still come out empty-handed.
fn jp_affine(acc : Jp, f : Field) -> Point {
  if fis_zero(acc.z, f.k) {
    return { x: 0, y: 0, zero: true, }
  }
  let at = mark(f)
  let zi = finv(acc.z, f)
  let zi2 = fsqr(zi, f)
  let zi3 = fmul(zi2, zi, f)
  let out = {
    x: fto(fmul(acc.x, zi2, f), f),
    y: fto(fmul(acc.y, zi3, f), f),
    zero: false,
  }
  release(f, at)
  out
}

///|
/// `[k]P` over the limb field, four bits at a time: each nibble costs four
/// doublings and one addition against the precomputed small multiples, so a
/// scalar multiplication is 64 additions and 256 doublings instead of 256 of
/// each. The loop covers the scalar's full width and the table is scanned
/// whole, so neither the count nor the sequence of operations follows `k`.
