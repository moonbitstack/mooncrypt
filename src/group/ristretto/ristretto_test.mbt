// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn hex(s : String) -> Bytes {
  try! @base16.decode(s)
}

///|
test "RFC 9496 Ristretto255 generator encoding and group laws" {
  let g = @ristretto.RistrettoPoint::generator()
  let id = @ristretto.RistrettoPoint::identity()
  assert_eq(
    @base16.encode(id.encode()[:]),
    "0000000000000000000000000000000000000000000000000000000000000000",
  )
  assert_eq(
    @base16.encode(g.encode()[:]),
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
  )
  let g2 = g.add(g)
  assert_eq(
    @base16.encode(g2.encode()[:]),
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
  )
  let dec = @ristretto.RistrettoPoint::decode(g2.encode()[:])
  assert_true(dec.equal(g2))
  // Scalar multiplication & inverse
  let s = @ristretto.RistrettoScalar::from_bytes_wide(
    hex("0700000000000000")[:],
  )
  let s_inv = s.inv()
  assert_true(g.mul(s).mul(s_inv).equal(g))
  // Non-canonical negative encoding must be rejected
  let mut rejected = false
  try {
    let _ = @ristretto.RistrettoPoint::decode(
      hex("0100000000000000000000000000000000000000000000000000000000000000")[:],
    )
  } catch {
    @spec.Broken::Weak => rejected = true
    _ => ()
  }
  assert_true(rejected)
}

///|
test "Ristretto255 from_uniform_bytes determinism" {
  let u = Bytes::makei(64, i => (i * 3 + 1).to_byte())
  let p1 = @ristretto.RistrettoPoint::from_uniform_bytes(u[:])
  let p2 = @ristretto.RistrettoPoint::from_uniform_bytes(u[:])
  assert_eq(p1.encode(), p2.encode())
  assert_true(@ristretto.RistrettoPoint::decode(p1.encode()[:]).equal(p1))
}

///|
test "Decaf448 identity and generator group operations" {
  let id = @ristretto.Decaf448Point::identity()
  let g = @ristretto.Decaf448Point::generator()
  assert_true(g.add(id).equal(g))
  assert_true(g.add(g.neg()).equal(id))
  assert_true(g.mul(3N).equal(g.add(g).add(g)))
}
