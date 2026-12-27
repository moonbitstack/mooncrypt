// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn mul_limb(c : Curve, k : BigInt, pt : Point) -> Point {
  let f = field_of(c)
  let size = c.size()
  let scalar = k.to_octets(length=size)
  let z_one = copy_limbs(f.one, f.k)
  let table = table_of({ x: ffrom(pt.x, f), y: ffrom(pt.y, f), z: z_one, }, f)
  let mut acc = jp_infinity(f)
  for i in 0..<(size * 2) {
    if i > 0 {
      for _ in 0..<4 {
        acc = jp_double(acc, f)
      }
    }
    acc = jp_add(acc, window_lookup(table, digit_at(scalar, i), f), f)
  }
  jp_affine(acc, f)
}

///|
/// `[k1]G + [k2]P`, in one loop: the doublings are shared, and the half against
/// the fixed base comes from the comb table instead of a second window. That is
/// the shape of every signature verification here.
///
/// The two halves want different numbers of doublings — the comb needs `d - 1`,
/// the window one per scalar bit — so the comb rows are spent in the last `d`
/// steps, where a row is worth `2^j` with `j` the number of doublings still to
/// come. Doubling a partial sum that is still zero costs nothing but the
/// doublings it was going to make anyway.
fn mul2_g_window_limb(c : Curve, k1 : BigInt, k2 : BigInt, pt : Point) -> Point {
  let table = fixed_base_of(c)
  let f = field_of(c)
  let kk = f.k
  let w = fixed_window
  let size = c.size()
  let bit_count = size * 8
  let d = (bits(params(c).n) + w - 1) / w
  let len = (w * d + 7) / 8
  let s1 = k1.to_octets(length=len)
  let s2 = k2.to_octets(length=size)
  let z_one = copy_limbs(f.one, f.k)
  let win = table_of({ x: ffrom(pt.x, f), y: ffrom(pt.y, f), z: z_one, }, f)
  let ex = FixedArray::make(kk, 0UL)
  let ey = FixedArray::make(kk, 0UL)
  let mut acc = jp_infinity(f)
  for i in 0..<bit_count {
    if i > 0 {
      acc = jp_double(acc, f)
    }
    if (i + 1) % 4 == 0 {
      acc = jp_add(acc, window_lookup(win, digit_at(s2, i / 4), f), f)
    }
    if i >= bit_count - d {
      let j = bit_count - 1 - i
      let row = comb_row(s1, j, w, d, len)
      comb_entry(table, row, ex, ey, f)
      acc = jp_madd(acc, ex, ey, f)
    }
  }
  jp_affine(acc, f)
}

///|
/// The comb table for `curve`. Exhaustive on purpose: a curve without a table
/// does not compile, so adding one means running the generator rather than
/// quietly falling back to the slow path.
fn fixed_base_of(c : Curve) -> FixedArray[UInt64] {
  match c {
    P256 => p256_fixed
    P384 => p384_fixed
    P521 => p521_fixed
    Secp256k1 => secp256k1_fixed
    BrainpoolP256r1 => brainpool_p256_fixed
    BrainpoolP384r1 => brainpool_p384_fixed
    BrainpoolP512r1 => brainpool_p512_fixed
  }
}

///|
/// The comb entry a row names, read whole: every one of the `2^w` entries is
/// loaded and the match kept by a mask, because an index would put the scalar
/// into the cache line pattern — the one thing this table must not leak.
fn comb_entry(
  table : FixedArray[UInt64],
  row : Int32,
  out_x : Fp,
  out_y : Fp,
  f : Field,
) -> Unit {
  let kk = f.k
  for i in 0..<kk {
    out_x.unsafe_set(i, 0UL)
    out_y.unsafe_set(i, 0UL)
  }
  for e in 0..<(1 << fixed_window) {
    let mask = digit_mask(e, row)
    let at = e * 2 * kk
    for i in 0..<kk {
      out_x.unsafe_set(
        i,
        out_x.unsafe_get(i) ^
        (mask & (table.unsafe_get(at + i) ^ out_x.unsafe_get(i))),
      )
      out_y.unsafe_set(
        i,
        out_y.unsafe_get(i) ^
        (mask & (table.unsafe_get(at + kk + i) ^ out_y.unsafe_get(i))),
      )
    }
  }
}

///|
/// Row `j` of the scalar's bit matrix: bit `i` is scalar bit `i·d + j`, counted
/// from the least significant end of a `len`-byte big-endian scalar.
fn comb_row(
  scalar : BytesView,
  j : Int32,
  w : Int32,
  d : Int32,
  len : Int32,
) -> Int32 {
  let mut row = 0
  for i in 0..<w {
    let t = i * d + j
    let byte = scalar.unsafe_get(len - 1 - t / 8).to_int()
    row = row | (((byte >> (t % 8)) & 1) << i)
  }
  row
}

///|
/// `P + Q` where `Q` is affine and comes from the comb table, so `Z2 = 1`:
/// seven multiplications instead of ten. `madd-2007-bl`.
fn jp_madd_raw(a : Jp, x : Fp, y : Fp, f : Field) -> Jp {
  let at = mark(f)
  let z1z1 = fsqr(a.z, f)
  let u2 = fmul(x, z1z1, f)
  let s2 = fmul(fmul(y, a.z, f), z1z1, f)
  let h = fsub(u2, a.x, f)
  let hh = fsqr(h, f)
  let i = fadd(fadd(hh, hh, f), fadd(hh, hh, f), f)
  let j = fmul(h, i, f)
  let dy = fsub(s2, a.y, f)
  let r = fadd(dy, dy, f)
  let v = fmul(a.x, i, f)
  let x3 = fsub(fsub(fsqr(r, f), j, f), fadd(v, v, f), f)
  let y1j = fmul(a.y, j, f)
  let y3 = fsub(fmul(r, fsub(v, x3, f), f), fadd(y1j, y1j, f), f)
  let zh = fadd(a.z, h, f)
  let z3 = fsub(fsub(fsqr(zh, f), z1z1, f), hh, f)
  settled(x3, y3, z3, f, at)
}

///|
/// The same, with the two infinities folded in. A table entry of `(0, 0)` is the
/// point at infinity — that is `T[0]`, which a zero row reaches — and is given a
/// `z` of zero so the selection lands on the accumulator rather than on a false
/// affine point.
fn jp_madd(a : Jp, x : Fp, y : Fp, f : Field) -> Jp {
  let out = jp_madd_raw(a, x, y, f)
  let all = 0xFFFFFFFFFFFFFFFFUL
  let k = f.k
  let a_gone = fzero_mask(a.z, k)
  let e_gone = fzero_mask(x, k) & fzero_mask(y, k)
  fselect_into(a_gone, out.x, x, k)
  fselect_into(a_gone, out.y, y, k)
  // The entry's `z` is one where the row is present and zero where it is the
  // point at infinity, so the selection never lands on a false affine point.
  for i in 0..<k {
    let z_entry = f.one.unsafe_get(i) & (e_gone ^ all)
    out.z.unsafe_set(
      i,
      out.z.unsafe_get(i) ^ (a_gone & (z_entry ^ out.z.unsafe_get(i))),
    )
  }
  let only_b = e_gone & (a_gone ^ all)
  fselect_into(only_b, out.x, a.x, k)
  fselect_into(only_b, out.y, a.y, k)
  fselect_into(only_b, out.z, a.z, k)
  out
}

///|
/// `[k]G` through the comb table: `d - 1` doublings and `d` mixed additions,
/// against one doubling per scalar bit for the general path. The table is read
/// whole — one entry per row, chosen by a mask — so the pattern of reads does
/// not follow `k`.
fn mul_g_limb(c : Curve, k : BigInt) -> Point {
  let table = fixed_base_of(c)
  let f = field_of(c)
  let kk = f.k
  let w = fixed_window
  let d = (bits(params(c).n) + w - 1) / w
  let len = (w * d + 7) / 8
  let scalar = k.to_octets(length=len)
  let ex = FixedArray::make(kk, 0UL)
  let ey = FixedArray::make(kk, 0UL)
  let mut acc = jp_infinity(f)
  let mut j = d - 1
  while j >= 0 {
    if j < d - 1 {
      acc = jp_double(acc, f)
    }
    let row = comb_row(scalar, j, w, d, len)
    comb_entry(table, row, ex, ey, f)
    acc = jp_madd(acc, ex, ey, f)
    j = j - 1
  }
  jp_affine(acc, f)
}

// ------------------------------------------------------------ secp256k1 GLV

///|
/// `secp256k1` has `p ≡ 1 (mod 3)`, so the curve carries an endomorphism
/// `φ(x, y) = (βx, y)` with `β³ = 1 (mod p)`, and `φ` is multiplication by `λ`
/// with `λ³ = 1 (mod n)`. A scalar can therefore be split in two halves of half
/// the width — the lattice below is the one the GLV paper gives for this curve —
/// and `[k]P` becomes `[k₁]P + [k₂]φ(P)` with both halves under `2^128`. That
/// halves the doublings, which is where most of the work is.
