// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Fixed-width field arithmetic for the Weierstrass curves, in 32-bit limbs with
// Montgomery multiplication. This is the hot path behind `mul`: the BigInt type
// still carries a point across the API, but the scalar multiplication itself is
// limb arithmetic with a branch-free conditional swap, so it neither allocates a
// bignum per operation nor branches on a scalar bit.
//
// The modulus, `R^2 mod p` and the Montgomery constant are derived once per
// multiplication from the curve's parameters, which are public, so the setup is
// allowed to depend on them.

///|
let limb_mask : UInt64 = 0xFFFFFFFFUL

///|
/// A field element in Montgomery form: `a * R mod p`, with `R = 2^(32k)`.
type Fp = FixedArray[UInt64]

///|
priv struct Field {
  k : Int32
  p : Fp
  n0 : UInt64
  r2 : Fp
  one : Fp
  a : Fp
  exp : Fp
  exp_bits : Int32
  // Which doubling formula applies: `a = -3` and `a = 0` both have a cheaper one
  // than the general `a`, and between them they cover five of the seven curves
  // here. Public, so the branch it drives is not one a secret can steer.
  a_kind : Int32
  // The wide product goes here instead of into a fresh array: no multiplication
  // nests inside another, so one buffer per field is enough and it takes the
  // largest allocation out of the hot loop.
  scratch : FixedArray[UInt64]
  // Field elements handed out to the arithmetic instead of being allocated:
  // a scalar multiplication makes some six thousand of them, and the allocation
  // was a quarter of the time each one took. `used` is a one-element array
  // because the field itself is passed by value everywhere.
  pool : FixedArray[Fp]
  used : FixedArray[Int32]
}

///|
/// How deep the pool goes: the longest expression in the point arithmetic is
/// about twenty live elements, and the rest is margin. Running past it is not an
/// error — `take` falls back to allocating, which is only slower.
let pool_depth : Int32 = 48

///|
/// A field element to write into. The caller owns it until the matching
/// [`release`], and every producer overwrites all `k` limbs.
fn take(f : Field) -> Fp {
  let at = f.used.unsafe_get(0)
  if at < f.pool.length() {
    f.used.unsafe_set(0, at + 1)
    f.pool.unsafe_get(at)
  } else {
    FixedArray::make(f.k, 0UL)
  }
}

///|
fn mark(f : Field) -> Int32 {
  f.used.unsafe_get(0)
}

///|
fn release(f : Field, at : Int32) -> Unit {
  f.used.unsafe_set(0, at)
}

///|
/// The limbs of a big-endian byte string, least significant first.
fn limbs_from_be(bytes : BytesView, k : Int32) -> Fp {
  let out = FixedArray::make(k, 0UL)
  for i in 0..<k {
    let at = k * 4 - 4 * (i + 1)
    out[i] = (bytes[at].to_int().to_uint64() << 24) |
      (bytes[at + 1].to_int().to_uint64() << 16) |
      (bytes[at + 2].to_int().to_uint64() << 8) |
      bytes[at + 3].to_int().to_uint64()
  }
  out
}

///|
/// The big-endian bytes of a limb string.
fn limbs_to_be(limbs : Fp, k : Int32) -> Bytes {
  let out = FixedArray::make(k * 4, b'\x00')
  for i in 0..<k {
    let at = k * 4 - 4 * (i + 1)
    out[at] = ((limbs[i] >> 24) & 0xFFUL).to_byte()
    out[at + 1] = ((limbs[i] >> 16) & 0xFFUL).to_byte()
    out[at + 2] = ((limbs[i] >> 8) & 0xFFUL).to_byte()
    out[at + 3] = (limbs[i] & 0xFFUL).to_byte()
  }
  Bytes::from_array(out)
}

///|
fn copy_limbs(a : Fp, k : Int32) -> Fp {
  let out = FixedArray::make(k, 0UL)
  for i in 0..<k {
    out[i] = a[i]
  }
  out
}

///|
fn fis_zero(a : Fp, k : Int32) -> Bool {
  let mut acc = 0UL
  for i in 0..<k {
    acc = acc | a[i]
  }
  acc == 0UL
}

///|
fn bit_of_limbs(a : Fp, i : Int32) -> Bool {
  ((a[i / 32] >> (i % 32)) & 1UL) == 1UL
}

///|
/// `a + b mod p`. The conditional subtraction happens in place, so this is one
/// allocation and three passes — it is the most-called function in the point
/// arithmetic and `reduce` was allocating three arrays for it.
fn fadd(a : Fp, b : Fp, f : Field) -> Fp {
  let k = f.k
  let p = f.p
  let out = take(f)
  let mut carry = 0UL
  for i in 0..<k {
    let s = a.unsafe_get(i) + b.unsafe_get(i) + carry
    out.unsafe_set(i, s & limb_mask)
    carry = s >> 32
  }
  let mut borrow = 0UL
  for i in 0..<k {
    let d = out.unsafe_get(i) - p.unsafe_get(i) - borrow
    out.unsafe_set(i, d & limb_mask)
    borrow = d >> 63
  }
  // The subtraction stands unless it borrowed with nothing above it; then `p`
  // goes back on. A mask, not a branch: both limbs are secret.
  let restore = 0UL - (borrow & (carry ^ 1UL))
  let mut adding = 0UL
  for i in 0..<k {
    let s = out.unsafe_get(i) + (p.unsafe_get(i) & restore) + adding
    out.unsafe_set(i, s & limb_mask)
    adding = s >> 32
  }
  out
}

///|
/// `a - b mod p`.
fn fsub(a : Fp, b : Fp, f : Field) -> Fp {
  let k = f.k
  let r = take(f)
  let mut borrow = 0UL
  for i in 0..<k {
    let d = a.unsafe_get(i) - b.unsafe_get(i) - borrow
    r.unsafe_set(i, d & limb_mask)
    borrow = d >> 63
  }
  let mask = 0UL - borrow
  let mut carry = 0UL
  for i in 0..<k {
    let s = r.unsafe_get(i) + (f.p.unsafe_get(i) & mask) + carry
    r.unsafe_set(i, s & limb_mask)
    carry = s >> 32
  }
  r
}

///|
/// Montgomery reduction of the wide product in `t`, `t * R^-1 mod p`. The
/// index arithmetic is in range by construction and the final conditional
/// subtraction is a mask, so the loop branches on nothing. `fmul` interleaves
/// its own reduction; this one serves `fsqr`, whose symmetric product is
/// cheaper to build whole.
fn mont_reduce(t : FixedArray[UInt64], f : Field) -> Fp {
  let k = f.k
  let p = f.p
  for i in 0..<k {
    let m = (t.unsafe_get(i) * f.n0) & 0xFFFFFFFFUL
    let mut carry = 0UL
    for j in 0..<k {
      let uv = t.unsafe_get(i + j) + m * p.unsafe_get(j) + carry
      t.unsafe_set(i + j, uv & 0xFFFFFFFFUL)
      carry = uv >> 32
    }
    let s = t.unsafe_get(i + k) + carry
    t.unsafe_set(i + k, s & 0xFFFFFFFFUL)
    t.unsafe_set(i + k + 1, t.unsafe_get(i + k + 1) + (s >> 32))
  }
  let out = take(f)
  for i in 0..<k {
    out.unsafe_set(i, t.unsafe_get(k + i))
  }
  let mut borrow = 0UL
  for i in 0..<k {
    let d = out.unsafe_get(i) - p.unsafe_get(i) - borrow
    out.unsafe_set(i, d & 0xFFFFFFFFUL)
    borrow = d >> 63
  }
  // `borrow` is the carry out of `t - p`; when it differs from the top limb of
  // `t` the subtraction should not have happened, so `p` goes back on.
  let mask = 0UL - (borrow ^ t.unsafe_get(2 * k))
  let mut carry = 0UL
  for i in 0..<k {
    let s = out.unsafe_get(i) + (p.unsafe_get(i) & mask) + carry
    out.unsafe_set(i, s & 0xFFFFFFFFUL)
    carry = s >> 32
  }
  out
}

///|
/// `a * b * R^-1 mod p`, interleaving the product with the reduction: after
/// each row of `a * b` one limb falls out of the Montgomery reduction, so the
/// accumulator only ever holds `k + 2` limbs and stays in cache, where a
/// separate product and reduction walk `2k + 2` twice. This is the single most
/// called routine in a scalar multiplication, so the shorter walk is worth the
/// less readable index arithmetic.
fn fmul(a : Fp, b : Fp, f : Field) -> Fp {
  let k = f.k
  let p = f.p
  let t = f.scratch
  for i in 0..<(k + 2) {
    t.unsafe_set(i, 0UL)
  }
  for i in 0..<k {
    let bi = b.unsafe_get(i)
    let mut carry = 0UL
    for j in 0..<k {
      let uv = t.unsafe_get(j) + a.unsafe_get(j) * bi + carry
      t.unsafe_set(j, uv & 0xFFFFFFFFUL)
      carry = uv >> 32
    }
    let s = t.unsafe_get(k) + carry
    t.unsafe_set(k, s & 0xFFFFFFFFUL)
    t.unsafe_set(k + 1, t.unsafe_get(k + 1) + (s >> 32))
    // The low limb is now a multiple of the radix; clear it.
    let m = (t.unsafe_get(0) * f.n0) & 0xFFFFFFFFUL
    let mut down = (t.unsafe_get(0) + m * p.unsafe_get(0)) >> 32
    for j in 1..<k {
      let uv = t.unsafe_get(j) + m * p.unsafe_get(j) + down
      t.unsafe_set(j - 1, uv & 0xFFFFFFFFUL)
      down = uv >> 32
    }
    let s2 = t.unsafe_get(k) + down
    t.unsafe_set(k - 1, s2 & 0xFFFFFFFFUL)
    t.unsafe_set(k, t.unsafe_get(k + 1) + (s2 >> 32))
    t.unsafe_set(k + 1, 0UL)
  }
  let out = take(f)
  for i in 0..<k {
    out.unsafe_set(i, t.unsafe_get(i))
  }
  let mut borrow = 0UL
  for i in 0..<k {
    let d = out.unsafe_get(i) - p.unsafe_get(i) - borrow
    out.unsafe_set(i, d & 0xFFFFFFFFUL)
    borrow = d >> 63
  }
  // `borrow` is the carry out of `a - p`; when it differs from the limb above
  // the subtraction should not have happened, so `p` goes back on.
  let mask = 0UL - (borrow ^ t.unsafe_get(k))
  let mut adding = 0UL
  for i in 0..<k {
    let s = out.unsafe_get(i) + (p.unsafe_get(i) & mask) + adding
    out.unsafe_set(i, s & 0xFFFFFFFFUL)
    adding = s >> 32
  }
  out
}

///|
/// `a^2`, by the symmetric product: `a * a` costs `k^2` limb products, but the
/// off-diagonal half of them is counted twice and can be computed once — so the
/// square is `k(k+1)/2` products and a doubling. Squaring is the most frequent
/// field operation in the point arithmetic (five to eight per doubling, five
/// per addition), so this is where a quarter of the multiplications go.
fn fsqr(a : Fp, f : Field) -> Fp {
  let k = f.k
  let t = f.scratch
  for i in 0..<(2 * k + 2) {
    t.unsafe_set(i, 0UL)
  }
  // The upper triangle: for row `i` the columns below the diagonal are left
  // alone, and the carry out of each row lands on a limb no earlier row wrote.
  for i in 0..<k {
    let ai = a.unsafe_get(i)
    let mut carry = 0UL
    for j in (i + 1)..<k {
      let uv = t.unsafe_get(i + j) + ai * a.unsafe_get(j) + carry
      t.unsafe_set(i + j, uv & 0xFFFFFFFFUL)
      carry = uv >> 32
    }
    t.unsafe_set(i + k, carry)
  }
  // Everything above the diagonal is counted twice and the diagonal once, so
  // one pass doubles a limb and adds the diagonal limb above it. Writing the
  // diagonal square in place rather than into a second buffer saves a pass over
  // the whole product, which is what made the square cost more than the
  // product it saves multiplications from.
  let mut carry = 0UL
  for h in 0..<k {
    let sq = a.unsafe_get(h) * a.unsafe_get(h)
    let lo = (t.unsafe_get(2 * h) << 1) + carry + (sq & 0xFFFFFFFFUL)
    t.unsafe_set(2 * h, lo & 0xFFFFFFFFUL)
    let hi = (t.unsafe_get(2 * h + 1) << 1) + (lo >> 32) + (sq >> 32)
    t.unsafe_set(2 * h + 1, hi & 0xFFFFFFFFUL)
    carry = hi >> 32
  }
  // A square below `2^(32k·2)` never carries out of the doubling, but the
  // diagonal can, so the top two limbs still take the last carry in limb order.
  let mut j = 2 * k
  while j < 2 * k + 2 {
    let s = t.unsafe_get(j) + carry
    t.unsafe_set(j, s & 0xFFFFFFFFUL)
    carry = s >> 32
    j = j + 1
  }
  mont_reduce(t, f)
}

///|
/// Convert a plain integer into Montgomery form.
fn ffrom(value : BigInt, f : Field) -> Fp {
  let plain = limbs_from_be(value.to_octets(length=f.k * 4)[:], f.k)
  fmul(plain, f.r2, f)
}

///|
/// Convert a Montgomery element back to a plain integer.
fn fto(value : Fp, f : Field) -> BigInt {
  let one_plain = FixedArray::make(f.k, 0UL)
  one_plain[0] = 1UL
  BigInt::from_octets(limbs_to_be(fmul(value, one_plain, f), f.k)[:])
}

///|
/// `a^-1`, by Fermat: `a^(p-2)`, a fixed exponent, so the loop shape does not
/// depend on `a`.
fn finv(a : Fp, f : Field) -> Fp {
  let mut r = copy_limbs(f.one, f.k)
  let mut i = f.exp_bits - 1
  while i >= 0 {
    r = fsqr(r, f)
    if bit_of_limbs(f.exp, i) {
      r = fmul(r, a, f)
    }
    i = i - 1
  }
  r
}

///|
/// Build the field for `curve`: the modulus, `R^2`, the Montgomery constant and
/// `p-2` for the inverse.
