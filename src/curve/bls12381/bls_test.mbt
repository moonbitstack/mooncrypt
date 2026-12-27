// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "BLS12-381 G1/G2 generators and pairing bilinearity" {
  let g1 = @bls12381.G1Point::generator()
  let g2 = @bls12381.G2Point::generator()
  assert_eq(g1.encode().length(), 48)
  assert_eq(g2.encode().length(), 96)
  assert_true(@bls12381.G1Point::decode(g1.encode()[:]).equal(g1))
  let a = 7N
  let b = 13N
  let lhs = @bls12381.pairing(g1.mul(a), g2.mul(b))
  let rhs = @bls12381.pairing(g1, g2).pow(a * b)
  assert_true(lhs.equal(rhs))
}

///|
test "BLS12-381 sign, verify, and aggregate verification" {
  let sk1 = @bls12381.PrivateKey::new(
    Bytes::makei(32, i => (i + 1).to_byte())[:],
  )
  let sk2 = @bls12381.PrivateKey::new(
    Bytes::makei(32, i => (i + 9).to_byte())[:],
  )
  let pk1 = sk1.public_key()
  let pk2 = sk2.public_key()
  let m1 = b"block-header-1"[:]
  let m2 = b"block-header-2"[:]
  let s1 = sk1.sign(m1)
  let s2 = sk2.sign(m2)
  assert_true(pk1.verify(m1, s1))
  assert_false(pk1.verify(m2, s1))
  let agg = @bls12381.aggregate([s1, s2][:])
  assert_true(@bls12381.verify_aggregate([pk1, pk2][:], [m1, m2][:], agg))
  assert_false(@bls12381.verify_aggregate([pk1, pk2][:], [m2, m1][:], agg))
}
