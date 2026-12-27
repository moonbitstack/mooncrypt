// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv struct Counter {
  mut s : Byte
}

///|
impl @moonseed.Source for Counter with fn fill(
  self : Counter,
  out : FixedArray[Byte],
) -> Unit {
  for i in 0..<out.length() {
    self.s = self.s + b'\x2B'
    out[i] = self.s ^ i.to_byte()
  }
}

///|
test "Shamir GF(2^8) split and combine across subsets" {
  let rng : Counter = { s: b'\x11', }
  let secret = b"threshold secret key 123456!"[:]
  let shares = @shamir.split(secret~, threshold=3, shares=5, rng)
  assert_eq(shares.length(), 5)
  assert_eq(
    @shamir.combine([shares[0], shares[1], shares[2]][:]),
    secret.to_owned(),
  )
  assert_eq(
    @shamir.combine([shares[1], shares[3], shares[4]][:]),
    secret.to_owned(),
  )
  assert_eq(
    @shamir.combine([shares[0], shares[2], shares[4]][:]),
    secret.to_owned(),
  )
  // Fewer than threshold reconstructs a different value
  assert_true(@shamir.combine([shares[0], shares[1]][:]) != secret.to_owned())
}

///|
test "Feldman VSS verifies honest shares and rejects tampered shares" {
  // Safe prime p = 2q + 1, q = 11, p = 23, g = 4 (order 11)
  let p = 23N
  let q = 11N
  let g = 4N
  let coeffs : Array[BigInt] = [7N, 3N, 5N]
  let (commit, shares) = @shamir.feldman_deal(p, q, g, coeffs[:], 5)
  for pair in shares {
    assert_true(commit.verify_share(pair.0, pair.1))
  }
  assert_false(commit.verify_share(shares[0].0, (shares[0].1 + 1N) % q))
}
