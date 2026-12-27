// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Mont::pow(
  self : Mont,
  base : FixedArray[UInt64],
  exp : BigInt,
) -> FixedArray[UInt64] {
  let size = self.size
  let table = FixedArray::make(16 * size, 0UL)
  let entry = copied(base)
  for i in 0..<size {
    table[i] = self.one[i]
    table[size + i] = base[i]
  }
  for k in 2..<16 {
    self.mul(entry, entry, base)
    for i in 0..<size {
      table[k * size + i] = entry[i]
    }
  }
  let e = limbs(exp, size)
  let r = copied(self.one)
  let mut w = 8 * size - 1
  while w >= 0 {
    for _ in 0..<4 {
      self.sqr(r, r)
    }
    let nibble = (e[w / 8] >> (4 * (w % 8))) & 0xFUL
    for i in 0..<size {
      entry[i] = 0UL
    }
    for k in 0..<16 {
      // All ones when `k` is the nibble: `x - 1` borrows into the top bit only
      // for `x == 0`.
      let mask = 0UL - (((k.to_uint64() ^ nibble) - 1UL) >> 63)
      for i in 0..<size {
        entry[i] = entry[i] | (table[k * size + i] & mask)
      }
    }
    self.mul(r, r, entry)
    w = w - 1
  }
  r
}

///|
/// A plain integer below the modulus into the engine's form.
fn Mont::from(self : Mont, v : BigInt) -> FixedArray[UInt64] {
  let out = limbs(v, self.size)
  self.mul(out, out, self.r2)
  out
}

///|
/// A value in the engine's form back to the plain integer it stands for.
fn Mont::to(self : Mont, a : FixedArray[UInt64]) -> BigInt {
  let unit = FixedArray::make(self.size, 0UL)
  unit[0] = 1UL
  let out = FixedArray::make(self.size, 0UL)
  self.mul(out, a, unit)
  from_limbs(out)
}

///|
/// The Chinese-remainder half of a private key: the primes, the exponents reduced
/// against each factor's own group order, and the inverses Garner recombines
/// with. Each exponentiation runs over the full width of its own prime, so each
/// is fixed width, and the number of them is the key's prime count, which is
/// public key material. The Montgomery engines are built from these on the fly;
/// only the key material is carried, so nothing secret is held between
/// operations.
priv struct Crt {
  primes : Array[BigInt]
  exps : Array[BigInt]
  /// `coeffs[i]` is `(primes[0] * … * primes[i-1])^-1 mod primes[i]`, unused at
  /// zero: the chain below starts from the first prime's own residue.
  coeffs : Array[BigInt]
}

///|
/// Build the CRT half from primes the caller handed in: each exponent is `d`
/// reduced against its factor's own group order, so every half exponentiates to
/// the width of one prime rather than of the modulus. `e * d_i ≡ 1 (mod p_i - 1)`
/// holds for genuine factors; a set that fails it is `Weak`, refused here rather
/// than at a signature.
fn Crt::new(
  primes : Array[BigInt],
  d : BigInt,
  e : BigInt,
) -> Crt raise @spec.Broken {
  let crt = Crt::fitted(primes, d)
  for i in 0..<primes.length() {
    guard e * crt.exps[i] % (primes[i] - 1N) == 1N else { raise @spec.Weak }
  }
  crt
}

///|
/// The CRT half of factors already known to fit `d`, as a key just generated from
/// them does.
fn Crt::fitted(primes : Array[BigInt], d : BigInt) -> Crt {
  let exps : Array[BigInt] = []
  let coeffs : Array[BigInt] = []
  let mut prod = 1N
  for i in 0..<primes.length() {
    let p = primes[i]
    exps.push(d % (p - 1N))
    coeffs.push(if i == 0 { 0N } else { modinv(prod % p, p) })
    prod = prod * p
  }
  { primes, exps, coeffs, }
}

///|
/// The CRT private exponentiation of a value already below the modulus: one
/// fixed-width exponentiation per prime, then Garner's chain to put the residues
/// back together. Returns the value below `n`.
///
/// Garner adds one prime at a time — `x` is the value modulo the product of the
/// primes seen so far, and each step corrects it by a multiple of that product
/// so that it lands on the next residue too. A two-prime key takes one step and
/// a three-prime key two, which is the whole difference between them.
fn Crt::dp(self : Crt, c : BigInt) -> BigInt {
  let primes = self.primes
  let mut x = pow_mod(c % primes[0], self.exps[0], primes[0])
  let mut prod = primes[0]
  for i in 1..<primes.length() {
    let p = primes[i]
    let residue = pow_mod(c % p, self.exps[i], p)
    // `(residue - x) mod p`, non-negative: the correction Garner's step adds.
    let gap = ((residue - x % p) % p + p) % p
    let h = gap * self.coeffs[i] % p
    x = x + h * prod
    prod = prod * p
  }
  x % prod
}

///|
/// `base^exp mod modulus` in fixed width, for a secret exponent and a base below
/// the modulus.
fn pow_mod(base : BigInt, exp : BigInt, modulus : BigInt) -> BigInt {
  let m = Mont::new(modulus)
  m.to(m.pow(m.from(base), exp))
}
