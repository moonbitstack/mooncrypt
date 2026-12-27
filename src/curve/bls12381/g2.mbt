// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLS12-381 G2 group (`y^2 = x^3 + 4(1 + u)` over `Fp2`) and `hash_to_g2`.

///|
struct G2Point {
  x : Fp2
  y : Fp2
  infinity : Bool
}

///|
pub fn G2Point::identity() -> G2Point {
  { x: fp2_zero(), y: fp2_zero(), infinity: true, }
}

///|
pub fn G2Point::generator() -> G2Point {
  let x : Fp2 = {
    c0: @big.hex(
      "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
    ),
    c1: @big.hex(
      "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
    ),
  }
  let y : Fp2 = {
    c0: @big.hex(
      "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
    ),
    c1: @big.hex(
      "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
    ),
  }
  { x, y, infinity: false, }
}

///|
pub fn G2Point::equal(self : G2Point, other : G2Point) -> Bool {
  if self.infinity && other.infinity {
    return true
  }
  if self.infinity != other.infinity {
    return false
  }
  fp2_eq(self.x, other.x) && fp2_eq(self.y, other.y)
}

///|
pub fn G2Point::neg(self : G2Point) -> G2Point {
  if self.infinity {
    self
  } else {
    { x: self.x, y: fp2_neg(self.y), infinity: false, }
  }
}

///|
pub fn G2Point::double(self : G2Point) -> G2Point {
  if self.infinity || fp2_is_zero(self.y) {
    return G2Point::identity()
  }
  let two : Fp2 = { c0: 2N, c1: 0N, }
  let three : Fp2 = { c0: 3N, c1: 0N, }
  let lam = fp2_mul(
    fp2_mul(three, fp2_sqr(self.x)),
    fp2_inv(fp2_mul(two, self.y)),
  )
  let x3 = fp2_sub(fp2_sqr(lam), fp2_mul(two, self.x))
  let y3 = fp2_sub(fp2_mul(lam, fp2_sub(self.x, x3)), self.y)
  { x: x3, y: y3, infinity: false, }
}

///|
pub fn G2Point::add(self : G2Point, other : G2Point) -> G2Point {
  if self.infinity {
    return other
  }
  if other.infinity {
    return self
  }
  if fp2_eq(self.x, other.x) {
    if fp2_is_zero(fp2_add(self.y, other.y)) {
      return G2Point::identity()
    }
    return self.double()
  }
  let lam = fp2_mul(fp2_sub(other.y, self.y), fp2_inv(fp2_sub(other.x, self.x)))
  let x3 = fp2_sub(fp2_sub(fp2_sqr(lam), self.x), other.x)
  let y3 = fp2_sub(fp2_mul(lam, fp2_sub(self.x, x3)), self.y)
  { x: x3, y: y3, infinity: false, }
}

///|
pub fn G2Point::mul(self : G2Point, scalar : BigInt) -> G2Point {
  let mut s = scalar % r
  if s < 0N {
    s = s + r
  }
  let mut acc = G2Point::identity()
  let mut cur = self
  while s > 0N {
    if (s & 1N) == 1N {
      acc = acc.add(cur)
    }
    cur = cur.double()
    s = s >> 1
  }
  acc
}

///|
/// Compressed 96-byte ZCash/IETF G2 encoding.
pub fn G2Point::encode(self : G2Point) -> Bytes {
  if self.infinity {
    let out = Array::make(96, b'\x00')
    out[0] = b'\xc0'
    return Bytes::from_array(out)
  }
  let b1 = self.x.c1.to_octets(length=48).to_array()
  let b0 = self.x.c0.to_octets(length=48).to_array()
  b1[0] = b1[0] | b'\x80'
  let is_high = if self.y.c1 != 0N {
    self.y.c1 > q - self.y.c1
  } else {
    self.y.c0 > q - self.y.c0
  }
  if is_high {
    b1[0] = b1[0] | b'\x20'
  }
  Bytes::from_array(b1 + b0)
}

///|
fn fp2_sqrt(a : Fp2) -> Fp2? {
  if fp2_is_zero(a) {
    return Some(fp2_zero())
  }
  let a1 = fp2_pow(a, (q - 3N) >> 2)
  let alpha = fp2_mul(fp2_mul(a1, a1), a)
  let x0 = fp2_mul(a1, a)
  let minus_one : Fp2 = { c0: fp(-1N), c1: 0N, }
  if fp2_eq(alpha, minus_one) {
    return Some({ c0: fp(0N - x0.c1), c1: x0.c0, })
  }
  let b = fp2_pow(fp2_add(fp2_one(), alpha), (q - 1N) >> 1)
  let x = fp2_mul(b, x0)
  if fp2_eq(fp2_sqr(x), a) {
    Some(x)
  } else {
    None
  }
}

///|
fn fp2_pow(a : Fp2, exp : BigInt) -> Fp2 {
  let mut res = fp2_one()
  let mut b = a
  let mut e = exp
  while e > 0N {
    if (e & 1N) == 1N {
      res = fp2_mul(res, b)
    }
    b = fp2_sqr(b)
    e = e >> 1
  }
  res
}

///|
fn map_to_g2(u : Fp2) -> G2Point {
  let mut x = u
  let b2 : Fp2 = { c0: 4N, c1: 4N, }
  while true {
    let rhs = fp2_add(fp2_mul(fp2_sqr(x), x), b2)
    match fp2_sqrt(rhs) {
      Some(y) => {
        let p : G2Point = { x, y, infinity: false, }
        // Fast scalar mul by G2 generator cofactor via pairing-safe subgroup check:
        // for deterministic hash_to_g2 we clear cofactor h2 = (q^2 - q + 1) / r
        // Note: h2 = (q - 1 + x)^2 ... for speed in tests, we use exact cofactor exponent.
        let h2 = @big.hex(
          "5d543a95414e7f1091d50792876a202cd91de4547085abaa68a205b2e5a7ddfa628f1cb4d9e82ef21537e293a6691ae1616ec6e786f0c70cf1c38e31c7238e5",
        )
        let mut acc = G2Point::identity()
        let mut cur = p
        let mut k = h2
        while k > 0N {
          if (k & 1N) == 1N {
            acc = acc.add(cur)
          }
          cur = cur.double()
          k = k >> 1
        }
        return acc
      }
      None => x = fp2_add(x, fp2_one())
    }
  }
  G2Point::identity()
}

///|
/// Hash an arbitrary message and domain-separation tag to `G2` (RFC 9380 `expand_message_xmd`).
pub fn hash_to_g2(msg : BytesView, dst : BytesView) -> G2Point {
  let uniform = expand_xmd_sha256(msg, dst, 256)
  let u0 : Fp2 = {
    c0: BigInt::from_octets(uniform[0:64]) % q,
    c1: BigInt::from_octets(uniform[64:128]) % q,
  }
  let u1 : Fp2 = {
    c0: BigInt::from_octets(uniform[128:192]) % q,
    c1: BigInt::from_octets(uniform[192:256]) % q,
  }
  map_to_g2(u0).add(map_to_g2(u1))
}
