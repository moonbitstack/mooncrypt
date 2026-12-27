// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "X-Wing hybrid KEM round-trip and @spec.Kem lengths" {
  let k : &@spec.Kem = @hybrid.XWing::{ }
  assert_eq(k.shared(), 32)
  assert_eq(k.encapsulation(), 1216)
  assert_eq(k.ciphertext(), 1120)
  let seed = Bytes::makei(32, i => (i + 1).to_byte())
  let sk = @hybrid.XWingPrivate::from_seed(seed[:])
  let pk = sk.public_key()
  let es = Bytes::makei(32, i => (i + 40).to_byte())
  let m = Bytes::makei(32, i => (i + 80).to_byte())
  let (ct, ss1) = pk.encapsulate_with(es[:], m[:])
  assert_eq(ct.length(), 1120)
  assert_eq(ss1.length(), 32)
  let ss2 = sk.decapsulate(ct[:])
  assert_eq(ss1, ss2)
}

///|

///|
priv struct Counter {
  mut state : Byte
}

///|
impl @moonseed.Source for Counter with fn fill(
  self : Counter,
  out : FixedArray[Byte],
) -> Unit {
  for i in 0..<out.length() {
    self.state = self.state + b'\x17'
    out[i] = self.state ^ i.to_byte()
  }
}

///|
test "P256MlKem768 hybrid KEM round-trip" {
  let k : &@spec.Kem = @hybrid.P256MlKem768::{ }
  assert_eq(k.shared(), 32)
  assert_eq(k.encapsulation(), 1249)
  assert_eq(k.ciphertext(), 1153)
  let rng : Counter = { state: b'\x42', }
  let sk = @hybrid.P256HybridPrivate::generate(rng)
  let pk = sk.public_key()
  let (ct, ss1) = pk.encapsulate(rng)
  assert_eq(ct.length(), 1153)
  let ss2 = sk.decapsulate(ct[:])
  assert_eq(ss1, ss2)
}
